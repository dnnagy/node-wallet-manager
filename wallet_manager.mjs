import { getPass } from 'getpass';
import ethers from 'ethers';
import process from 'process';
import crypto from 'crypto';
import yargs from 'yargs/yargs';
import { hideBin } from 'yargs/helpers';
import { fileURLToPath } from 'url';

async function check_encrypt_decrypt(plaintext, password) {
    try {
        const enc = await encrypt_text(plaintext, password);
        const dec = await decrypt_text(enc.encrypted_text, password, Buffer.from(enc.salt, 'base64'));
        console.log(JSON.stringify({ enc, dec, ok: dec === plaintext }));
    } catch (error) {
        console.error('Error during encrypt/decrypt check:', error);
        process.exit(1);
    }
}

/**
 * Performs text encryption which yields similar resulust to running the following openSSL command:
 * echo "plaintext" | openssl enc -aes-256-cbc -a -md sha1 -pbkdf2 -pass pass:"pass" -S "salt_in_hex"
 * @param {*} plaintext 
 * @param {*} pass 
 * @param {*} salt 
 * @returns 
 */
export const encrypt_text = async (plaintext, pass, salt = null) => {
    return new Promise((resolve, reject) => {
        try {
            if (!salt) {
                salt = crypto.randomBytes(8); // 8 bytes salt
            }
            if (!Buffer.isBuffer(salt)) {
                throw new Error('Salt must be a Buffer. Did you forget Buffer.from(salt, \'base64\') ?');
            }

            // OpenSSL key derivation
            const keyIv = crypto.pbkdf2Sync(pass, salt, 10000, 48, 'sha1'); // 48 bytes for key and IV // Fix 1/3 apply the iteration count 10000
            const key = keyIv.slice(0, 32); // first 32 bytes for key
            const iv = keyIv.slice(32); // remaining 16 bytes for IV

            // Create cipher
            const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
            let encrypted = cipher.update(plaintext + '\n', 'utf8'); // Fix 2/3 append the line break
            encrypted = Buffer.concat([encrypted, cipher.final()]);

            // Combine all parts
            const result = encrypted; // Fix 3/3 Don't apply the prefix Salted__|<salt>

            const encrypted_text = result.toString('base64');

            resolve({ salt: salt.toString('base64'), encrypted_text: encrypted_text });
        } catch (error) {
            console.error('Error encrypting text.');
            reject(error);
        }
    });
}

/**
 * Performs text decryption which yields similar resulust to running the following openSSL command:
 * echo "encrypted_text" | openssl enc -d -aes-256-cbc -a -md sha1 -pbkdf2 -pass pass:"pass" -S "salt_in_hex"
 * @param {*} encryptedText 
 * @param {*} pass 
 * @param {*} salt 
 * @returns 
 */
export const decrypt_text = async (encryptedText, pass, salt = null) => {
    return new Promise((resolve, reject) => {
        try {
            if (!salt) {
                // For decryption, we need to know the salt used during encryption.
                throw new Error('Salt must be provided for decryption');
            }

            if (!Buffer.isBuffer(salt)) {
                throw new Error('Salt must be a Buffer. Did you forget Buffer.from(salt, \'base64\') ?');
            }

            // OpenSSL key derivation
            const keyIv = crypto.pbkdf2Sync(pass, salt, 10000, 48, 'sha1'); // 48 bytes for key and IV
            const key = keyIv.slice(0, 32); // first 32 bytes for key
            const iv = keyIv.slice(32); // remaining 16 bytes for IV

            // Decode the base64 encrypted text
            const encryptedBuffer = Buffer.from(encryptedText, 'base64');

            // Create decipher
            const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
            let decrypted = decipher.update(encryptedBuffer, 'base64', 'utf8');
            decrypted += decipher.final('utf8');

            // Remove the appended newline character
            decrypted = decrypted.replace(/\n$/, '');

            resolve(decrypted);
        } catch (error) {
            console.error('Error decrypting text.');
            reject(error);
        }
    });
}

export async function decrypt_mnemonic(encrypted_mnemonic) {
    return new Promise((resolve, reject) => {
        getPass({ prompt: 'Enter password' }, async (err, password) => {
            if (err) {
                reject(err);
            } else {
                const mnemonic = await decrypt_text(encrypted_mnemonic.encrypted_text, password, Buffer.from(encrypted_mnemonic.salt, 'base64'));
                resolve(mnemonic);
            }
        })
    })
}

export async function decrypt_private_key_rust(encrypted_key_b64, password) {
    const parts = encrypted_key_b64.split('.');
    if (parts.length !== 2) {
        throw new Error('Invalid encrypted key format. Expected "<nonce_b64>.<ciphertext_b64>"');
    }

    const nonce = Buffer.from(parts[0], 'base64');
    if (nonce.length !== 12) {
        throw new Error('Invalid nonce length. Expected 12 bytes for AES-256-GCM.');
    }

    const ciphertextAndTag = Buffer.from(parts[1], 'base64');
    if (ciphertextAndTag.length < 16) {
        throw new Error('Invalid ciphertext. Too short to contain GCM auth tag.');
    }

    const authTag = ciphertextAndTag.slice(ciphertextAndTag.length - 16);
    const ciphertext = ciphertextAndTag.slice(0, ciphertextAndTag.length - 16);

    const key = crypto.createHash('sha3-256').update(Buffer.from(password, 'utf8')).digest();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAuthTag(authTag);

    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString('utf8');
}

export async function encrypt_text_rust(plaintext, password) {
    const key = crypto.createHash('sha3-256').update(Buffer.from(password, 'utf8')).digest();
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const ciphertextAndTag = Buffer.concat([ciphertext, authTag]);
    return `${nonce.toString('base64')}.${ciphertextAndTag.toString('base64')}`;
}

function prompt_password_twice(prompt1, prompt2) {
    return new Promise((resolve, reject) => {
        getPass({ prompt: prompt1 }, (err, password1) => {
            if (err) {
                reject(err);
                return;
            }
            getPass({ prompt: prompt2 }, (err2, password2) => {
                if (err2) {
                    reject(err2);
                    return;
                }
                if (password1 !== password2) {
                    reject(new Error('Passwords do not match.'));
                    return;
                }
                resolve(password1);
            });
        });
    });
}

function looks_like_mnemonic(value) {
    if (typeof value !== 'string') return false;
    const words = value.trim().split(/\s+/).filter(Boolean);
    return words.length >= 12 && words.length <= 24;
}

function normalize_private_key(value) {
    let normalizedKey = value.trim();
    if (!normalizedKey.startsWith('0x')) {
        normalizedKey = '0x' + normalizedKey;
    }
    return normalizedKey;
}

function looks_like_private_key(value) {
    if (typeof value !== 'string') return false;
    const normalizedKey = normalize_private_key(value);
    const re = /^0x[0-9a-fA-F]{64}$/;
    return re.test(normalizedKey);
}

function parse_encrypted_json(input) {
    const parsed = JSON.parse(input);
    if (parsed && typeof parsed === 'object' && parsed.encryptedSeedPhrase && typeof parsed.encryptedSeedPhrase === 'object') {
        return { kind: 'legacy-mnemonic', payload: parsed.encryptedSeedPhrase };
    }
    if (parsed && typeof parsed === 'object' && typeof parsed.salt === 'string' && typeof parsed.encrypted_text === 'string') {
        return { kind: 'legacy-secret', payload: parsed };
    }
    throw new Error('Unsupported JSON format. Expected {salt, encrypted_text} or make-hdwallet output containing {encryptedSeedPhrase:{salt, encrypted_text}}');
}

async function derive_address_from_decrypted_secret(secret) {
    const trimmed = secret.trim();
    if (looks_like_private_key(trimmed)) {
        const wallet = new ethers.Wallet(normalize_private_key(trimmed));
        return wallet.address;
    }
    if (looks_like_mnemonic(trimmed)) {
        const wallet = ethers.Wallet.fromMnemonic(trimmed);
        return wallet.address;
    }
    throw new Error('Decrypted secret is neither a valid private key nor a mnemonic.');
}

/**
 * Decrypt an encrypted private key with password prompt
 * @param {Object} encrypted_private_key - Object with salt and encrypted_text properties
 * @returns {Promise<string>} The decrypted private key (hex string)
 */
export async function decrypt_private_key(encrypted_private_key) {
    return new Promise((resolve, reject) => {
        getPass({ prompt: 'Enter password for private key' }, async (err, password) => {
            if (err) {
                reject(err);
            } else {
                try {
                    const privateKey = await decrypt_text(encrypted_private_key.encrypted_text, password, Buffer.from(encrypted_private_key.salt, 'base64'));
                    resolve(privateKey);
                } catch (error) {
                    reject(error);
                }
            }
        })
    })
}

// Function to generate a HD wallet and encrypted seed phrase
export const make_hd_wallet = async (password, k = null) => {
    // Generate HD Wallet
    const mnemonic = ethers.utils.entropyToMnemonic(ethers.utils.randomBytes(16));
    const wallet = ethers.Wallet.fromMnemonic(mnemonic);

    // Generate first 5 wallet addresses
    const derived_wallet_addresses = [];
    for (let i = 0; i < 5; i++) {
        const derivedWallet = ethers.Wallet.fromMnemonic(mnemonic, `m/44'/60'/0'/0/${i}`);
        derived_wallet_addresses.push(derivedWallet.address);
    }

    // Encrypt the seed phrase
    try {
        const { salt, encrypted_text } = await encrypt_text(mnemonic, password);

        if (k) {
            const kth_wallet = ethers.Wallet.fromMnemonic(mnemonic, `m/44'/60'/0'/0/${k}`)
            const kth_wallet_address = kth_wallet.address

            return { address: wallet.address, encryptedSeedPhrase: { salt, encrypted_text }, derivedWalletAddresses: derived_wallet_addresses, k: k, kth_wallet_address: kth_wallet_address };
        }

        return { address: wallet.address, encryptedSeedPhrase: { salt, encrypted_text }, derivedWalletAddresses: derived_wallet_addresses };
    } catch (error) {
        console.error('Error encrypting seed phrase:', error.message);
        return null;
    }
};

// Command functions
const commands = {
    'make-hdwallet': async ({ k }) => {
        const parsedK = typeof k === 'number' && Number.isFinite(k) ? k : null;

        console.log("k=", parsedK)

        getPass({ prompt: 'Enter the password' }, (err, password1) => {
            if (err) {
                console.error('Error getting password:', err);
                return;
            }
            getPass({ prompt: 'Enter the password again' }, async (err, password2) => {
                if (err) {
                    console.error('Error getting password again:', err);
                    return;
                }
                if (password1 !== password2) {
                    console.error('Passwords do not match.');
                    return;
                }

                const walletDetails = await make_hd_wallet(password1, parsedK);

                if (walletDetails) {
                    console.log(JSON.stringify(walletDetails));
                }
            });
        });
    },

    'encrypt-text': async () => {
        // Use getpass for secret input so it doesn't appear in terminal history
        getPass({ prompt: 'Enter text to encrypt (hidden)' }, async (err, plaintext) => {
            if (err) {
                console.error('Error getting plaintext:', err);
                return;
            }
            if (!plaintext || !plaintext.trim()) {
                console.error('Plaintext is required.');
                process.exit(1);
            }

            getPass({ prompt: 'Enter encryption password' }, async (err, password1) => {
                if (err) {
                    console.error('Error getting password:', err);
                    return;
                }
                getPass({ prompt: 'Enter password again' }, async (err, password2) => {
                    if (err) {
                        console.error('Error getting password again', err);
                        return;
                    }
                    if (password1 !== password2) {
                        console.error('Passwords do not match.');
                        return;
                    }

                    try {
                        const enc_text = await encrypt_text(plaintext.trim(), password1);
                        console.log(JSON.stringify(enc_text));
                    } catch (error) {
                        console.error('Error encrypting text:', error);
                    }
                });
            });
        });
    },

    'encrypt-private-key': async () => {
        // Use getpass for private key input so it doesn't appear in terminal history
        getPass({ prompt: 'Enter private key to encrypt (hidden)' }, async (err, privateKey) => {
            if (err) {
                console.error('Error getting private key:', err);
                return;
            }
            if (!privateKey || !privateKey.trim()) {
                console.error('Private key is required.');
                process.exit(1);
            }

            // Validate private key format
            let normalizedKey = privateKey.trim();
            if (!normalizedKey.startsWith('0x')) {
                normalizedKey = '0x' + normalizedKey;
            }
            const re = /^0x[0-9a-fA-F]{64}$/;
            if (!re.test(normalizedKey)) {
                console.error('Invalid private key format. Must be a 32-byte hex string (64 hex chars).');
                process.exit(1);
            }

            getPass({ prompt: 'Enter encryption password' }, async (err, password1) => {
                if (err) {
                    console.error('Error getting password:', err);
                    return;
                }
                getPass({ prompt: 'Enter password again' }, async (err, password2) => {
                    if (err) {
                        console.error('Error getting password again', err);
                        return;
                    }
                    if (password1 !== password2) {
                        console.error('Passwords do not match.');
                        return;
                    }

                    try {
                        const { salt, encrypted_text } = await encrypt_text(normalizedKey, password1);
                        console.log('\nEncrypted private key (store this in your .env as ENCRYPTED_PRIVATE_KEY):');
                        console.log(JSON.stringify({ salt, encrypted_text }));
                        console.log('\nExample .env entry:');
                        console.log(`ENCRYPTED_PRIVATE_KEY='${JSON.stringify({ salt, encrypted_text })}'`);
                        
                        // Derive and show address for verification
                        try {
                            const wallet = new ethers.Wallet(normalizedKey);
                            console.log('\nDerived address (for verification):', wallet.address);
                        } catch (e) {
                            // Ignore if ethers fails
                        }
                    } catch (error) {
                        console.error('Error encrypting private key:', error);
                    }
                });
            });
        });
    },

    'decrypt-text': async ({ encryptedText, salt }) => {
        const enc_text = encryptedText;

        if (!enc_text) {
            console.error('Encrypted text argument is required.');
            process.exit(1);
        }


        if (!salt) {
            console.error('Salt (base64) argument is required.');
            process.exit(1);
        }

        getPass({ prompt: 'Enter the decryption password' }, async (err, password) => {
            if (err) {
                console.error('Error getting password:', err);
                return;
            }

            try {
                const decryptedText = await decrypt_text(enc_text, password, Buffer.from(salt, 'base64'));
                console.log(decryptedText);
            } catch (error) {
                console.error('Error decrypting text:', error);
            }
        });
    },

    'check-enc-dec': async () => {
        // Sample data for testing
        const plaintext = 'This is a test.';
        const password = 'mysecretpassword';

        check_encrypt_decrypt(plaintext, password);
    },

    'rust-enc-private-key-address': async ({ encryptedKey }) => {
        if (!encryptedKey || !encryptedKey.trim()) {
            console.error('Encrypted key argument is required.');
            process.exit(1);
        }

        getPass({ prompt: 'Enter password for Rust-encrypted private key' }, async (err, password) => {
            if (err) {
                console.error('Error getting password:', err);
                return;
            }

            try {
                const privateKeyRaw = await decrypt_private_key_rust(encryptedKey.trim(), password);
                let normalizedKey = privateKeyRaw.trim();
                if (!normalizedKey.startsWith('0x')) {
                    normalizedKey = '0x' + normalizedKey;
                }

                const wallet = new ethers.Wallet(normalizedKey);
                console.log(JSON.stringify({ address: wallet.address }));
            } catch (error) {
                console.error('Error decrypting Rust-encrypted private key:', error);
                process.exit(1);
            }
        });
    },

    'derive-address': async ({ encrypted, kind }) => {
        if (!encrypted || !encrypted.trim()) {
            console.error('Encrypted input argument is required.');
            process.exit(1);
        }

        const trimmed = encrypted.trim();
        getPass({ prompt: 'Enter password' }, async (err, password) => {
            if (err) {
                console.error('Error getting password:', err);
                return;
            }

            try {
                let decryptedSecret;

                const resolvedKind = kind || (() => {
                    if (trimmed.startsWith('{')) return 'json';
                    if (trimmed.includes('.') && !trimmed.includes('{')) return 'rust-private-key';
                    return 'json';
                })();

                if (resolvedKind === 'rust-private-key') {
                    decryptedSecret = await decrypt_private_key_rust(trimmed, password);
                } else {
                    const { kind: jsonKind, payload } = parse_encrypted_json(trimmed);
                    const secret = await decrypt_text(payload.encrypted_text, password, Buffer.from(payload.salt, 'base64'));

                    if (kind === 'legacy-private-key') {
                        decryptedSecret = secret;
                    } else if (kind === 'legacy-mnemonic') {
                        decryptedSecret = secret;
                    } else {
                        decryptedSecret = secret;
                    }
                }

                const address = await derive_address_from_decrypted_secret(decryptedSecret);
                console.log(JSON.stringify({ address }));
            } catch (error) {
                console.error('Error deriving address:', error);
                process.exit(1);
            }
        });
    },

    'convert-rust-to-legacy': async ({ encryptedKey, reusePassword }) => {
        if (!encryptedKey || !encryptedKey.trim()) {
            console.error('Encrypted key argument is required.');
            process.exit(1);
        }

        getPass({ prompt: 'Enter password for Rust-encrypted input' }, async (err, inPassword) => {
            if (err) {
                console.error('Error getting password:', err);
                return;
            }

            try {
                const secret = await decrypt_private_key_rust(encryptedKey.trim(), inPassword);
                const outPassword = reusePassword ? inPassword : await prompt_password_twice('Enter password for legacy output', 'Enter password for legacy output again');
                const legacy = await encrypt_text(secret, outPassword);
                console.log(JSON.stringify({ salt: legacy.salt, encrypted_text: legacy.encrypted_text }));
            } catch (error) {
                console.error('Error converting Rust encrypted key to legacy format:', error);
                process.exit(1);
            }
        });
    },

    'convert-legacy-to-rust': async ({ legacyJson, reusePassword }) => {
        if (!legacyJson || !legacyJson.trim()) {
            console.error('Legacy JSON argument is required.');
            process.exit(1);
        }

        let payload;
        try {
            ({ payload } = parse_encrypted_json(legacyJson.trim()));
        } catch (error) {
            console.error('Invalid legacy JSON:', error);
            process.exit(1);
        }

        getPass({ prompt: 'Enter password for legacy input' }, async (err, inPassword) => {
            if (err) {
                console.error('Error getting password:', err);
                return;
            }

            try {
                const secret = await decrypt_text(payload.encrypted_text, inPassword, Buffer.from(payload.salt, 'base64'));
                const outPassword = reusePassword ? inPassword : await prompt_password_twice('Enter password for Rust output', 'Enter password for Rust output again');
                const rust = await encrypt_text_rust(secret, outPassword);
                console.log(JSON.stringify({ encryptedKey: rust }));
            } catch (error) {
                console.error('Error converting legacy encrypted secret to Rust format:', error);
                process.exit(1);
            }
        });
    },

    'convert-format-roundtrip-test': async ({ input, kind }) => {
        if (!input || !input.trim()) {
            console.error('Input argument is required.');
            process.exit(1);
        }

        const trimmed = input.trim();

        if (kind === 'rust') {
            getPass({ prompt: 'Enter password for Rust input' }, async (err, password) => {
                if (err) {
                    console.error('Error getting password:', err);
                    return;
                }

                try {
                    const secret = await decrypt_private_key_rust(trimmed, password);
                    const legacy = await encrypt_text(secret, password);
                    const secret2 = await decrypt_text(legacy.encrypted_text, password, Buffer.from(legacy.salt, 'base64'));
                    const rust2 = await encrypt_text_rust(secret2, password);
                    const secret3 = await decrypt_private_key_rust(rust2, password);

                    console.log(JSON.stringify({
                        ok: secret === secret2 && secret === secret3,
                        rust_to_legacy_ok: secret === secret2,
                        legacy_to_rust_ok: secret === secret3,
                    }));
                } catch (error) {
                    console.error('Error during round-trip test:', error);
                    process.exit(1);
                }
            });
            return;
        }

        let payload;
        try {
            ({ payload } = parse_encrypted_json(trimmed));
        } catch (error) {
            console.error('Invalid legacy JSON:', error);
            process.exit(1);
        }

        getPass({ prompt: 'Enter password for legacy input' }, async (err, password) => {
            if (err) {
                console.error('Error getting password:', err);
                return;
            }

            try {
                const secret = await decrypt_text(payload.encrypted_text, password, Buffer.from(payload.salt, 'base64'));
                const rust = await encrypt_text_rust(secret, password);
                const secret2 = await decrypt_private_key_rust(rust, password);
                const legacy2 = await encrypt_text(secret2, password);
                const secret3 = await decrypt_text(legacy2.encrypted_text, password, Buffer.from(legacy2.salt, 'base64'));

                console.log(JSON.stringify({
                    ok: secret === secret2 && secret === secret3,
                    legacy_to_rust_ok: secret === secret2,
                    rust_to_legacy_ok: secret === secret3,
                }));
            } catch (error) {
                console.error('Error during round-trip test:', error);
                process.exit(1);
            }
        });
    },
};

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];

if (isMain) {
    yargs(hideBin(process.argv))
        .scriptName('wallet-manager')
        .command(
            'make-hdwallet [k]',
            'Generate an HD wallet and return encrypted seed phrase (optionally also return the k-th derived address)',
            (y) => y
                .positional('k', {
                    type: 'number',
                    describe: 'Derivation index (0-based) for the k-th wallet address to include',
                }),
            (args) => commands['make-hdwallet']({ k: args.k })
        )
        .command(
            'encrypt-text',
            'Encrypt text (entered via hidden prompt) with a password (entered twice)',
            (y) => y,
            () => commands['encrypt-text']()
        )
        .command(
            'decrypt-text <encryptedText> <salt>',
            'Decrypt an encrypted text payload using a password prompt',
            (y) => y
                .positional('encryptedText', {
                    type: 'string',
                    describe: 'Base64 encrypted text',
                    demandOption: true,
                })
                .positional('salt', {
                    type: 'string',
                    describe: 'Base64 salt used during encryption',
                    demandOption: true,
                }),
            (args) => commands['decrypt-text']({ encryptedText: args.encryptedText, salt: args.salt })
        )
        .command(
            'encrypt-private-key',
            'Encrypt a private key (entered via hidden prompt) with a password (entered twice)',
            (y) => y,
            () => commands['encrypt-private-key']()
        )
        .command(
            'check-enc-dec',
            'Run a quick encrypt/decrypt roundtrip check with sample data',
            (y) => y,
            () => commands['check-enc-dec']()
        )
        .command(
            'rust-enc-private-key-address <encryptedKey>',
            'Decrypt a Rust-encrypted private key (AES-256-GCM) and print the associated Ethereum address (without printing the private key)',
            (y) => y
                .positional('encryptedKey', {
                    type: 'string',
                    describe: 'Encrypted key in format "<nonce_b64>.<ciphertext_b64>"',
                    demandOption: true,
                }),
            (args) => commands['rust-enc-private-key-address']({ encryptedKey: args.encryptedKey })
        )
        .command(
            'derive-address <encrypted>',
            'Derive the Ethereum address from an encrypted wallet (supports Rust AES-256-GCM private keys, legacy {salt,encrypted_text}, or make-hdwallet JSON output). Prints only the address as JSON.',
            (y) => y
                .positional('encrypted', {
                    type: 'string',
                    describe: 'Encrypted wallet data (either "<nonce_b64>.<ciphertext_b64>" or JSON)',
                    demandOption: true,
                })
                .option('kind', {
                    type: 'string',
                    choices: ['auto', 'rust-private-key', 'legacy-private-key', 'legacy-mnemonic'],
                    default: 'auto',
                    describe: 'Override input type detection. auto tries to infer based on input format and decrypted content.',
                }),
            (args) => commands['derive-address']({ encrypted: args.encrypted, kind: args.kind === 'auto' ? null : args.kind })
        )
        .command(
            'convert-rust-to-legacy <encryptedKey>',
            'Convert Rust AES-256-GCM encrypted key ("<nonce_b64>.<ciphertext_b64>") into legacy JSON {salt, encrypted_text} by decrypting and re-encrypting (does not print plaintext).',
            (y) => y
                .positional('encryptedKey', {
                    type: 'string',
                    describe: 'Rust encrypted key in format "<nonce_b64>.<ciphertext_b64>"',
                    demandOption: true,
                })
                .option('reuse-password', {
                    type: 'boolean',
                    default: false,
                    describe: 'Reuse input password for output encryption (otherwise prompts for an output password twice).',
                }),
            (args) => commands['convert-rust-to-legacy']({ encryptedKey: args.encryptedKey, reusePassword: args['reuse-password'] })
        )
        .command(
            'convert-legacy-to-rust <legacyJson>',
            'Convert legacy JSON {salt, encrypted_text} (or make-hdwallet JSON) into Rust AES-256-GCM format by decrypting and re-encrypting (does not print plaintext).',
            (y) => y
                .positional('legacyJson', {
                    type: 'string',
                    describe: 'Legacy encrypted JSON ({salt, encrypted_text}) or make-hdwallet JSON output',
                    demandOption: true,
                })
                .option('reuse-password', {
                    type: 'boolean',
                    default: false,
                    describe: 'Reuse input password for output encryption (otherwise prompts for an output password twice).',
                }),
            (args) => commands['convert-legacy-to-rust']({ legacyJson: args.legacyJson, reusePassword: args['reuse-password'] })
        )
        .command(
            'convert-format-roundtrip-test <input>',
            'Round-trip integrity test for conversion both directions. Decrypts input and converts to the other format and back, comparing decrypted secrets; prints only JSON status flags.',
            (y) => y
                .positional('input', {
                    type: 'string',
                    describe: 'Rust encrypted key ("<nonce_b64>.<ciphertext_b64>") or legacy JSON',
                    demandOption: true,
                })
                .option('kind', {
                    type: 'string',
                    choices: ['rust', 'legacy'],
                    demandOption: true,
                    describe: 'Specify whether the input is Rust format or legacy JSON',
                }),
            (args) => commands['convert-format-roundtrip-test']({ input: args.input, kind: args.kind })
        )
        .demandCommand(1, 'Please provide a command.')
        .strictCommands()
        .recommendCommands()
        .help()
        .parse();
}
