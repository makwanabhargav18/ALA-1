// Storage for active session keypair & cryptographic components
let rsaKeyPair = null;
let encryptedAesKeyBuffer = null;
let encryptedPayloadBuffer = null;
let ivBuffer = null;

// Helper: Convert ArrayBuffer to Base64 String
function bufferToBase64(buffer) {
    let binary = '';
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary);
}

// Helper: Convert ArrayBuffer to Hex String
function bufferToHex(buffer) {
    return Array.from(new Uint8Array(buffer))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

// Generate RSA-OAEP Key Pair on Initialization
async function initializeKeys() {
    rsaKeyPair = await window.crypto.subtle.generateKey(
        {
            name: "RSA-OAEP",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
        },
        true,
        ["wrapKey", "unwrapKey"]
    );
}

// Handle Encryption Workflow
async function encryptMessage() {
    const inputMessage = document.getElementById('sender-input').value;
    if (!inputMessage) {
        alert("Please enter a message to encrypt.");
        return;
    }

    // 1. Generate AES-GCM Key (256-bit)
    const aesKey = await window.crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );

    // 2. Encrypt Message using AES Key
    const encoder = new TextEncoder();
    const encodedMessage = encoder.encode(inputMessage);
    ivBuffer = window.crypto.getRandomValues(new Uint8Array(12)); // 12-byte IV for GCM

    encryptedPayloadBuffer = await window.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: ivBuffer },
        aesKey,
        encodedMessage
    );

    // 3. Wrap (Encrypt) AES Key using RSA Public Key
    encryptedAesKeyBuffer = await window.crypto.subtle.wrapKey(
        "raw",
        aesKey,
        rsaKeyPair.publicKey,
        { name: "RSA-OAEP" }
    );

    // 4. Output Encrypted Data to Display
    document.getElementById('aes-encrypted').value = bufferToBase64(encryptedPayloadBuffer);
    document.getElementById('rsa-encrypted').value = bufferToBase64(encryptedAesKeyBuffer);
}

// Handle Decryption Workflow
async function decryptMessage() {
    if (!encryptedPayloadBuffer || !encryptedAesKeyBuffer) {
        alert("No encrypted data found to decrypt!");
        return;
    }

    try {
        // 1. Unwrap (Decrypt) AES Key using RSA Private Key
        const unwrappedAesKey = await window.crypto.subtle.unwrapKey(
            "raw",
            encryptedAesKeyBuffer,
            rsaKeyPair.privateKey,
            { name: "RSA-OAEP" },
            { name: "AES-GCM", length: 256 },
            true,
            ["decrypt"]
        );

        // 2. Export Raw AES Key to Display Hex
        const rawAesBuffer = await window.crypto.subtle.exportKey("raw", unwrappedAesKey);
        document.getElementById('recovered-key').value = bufferToHex(rawAesBuffer);

        // 3. Decrypt Payload using Unwrapped AES Key
        const decryptedBuffer = await window.crypto.subtle.decrypt(
            { name: "AES-GCM", iv: ivBuffer },
            unwrappedAesKey,
            encryptedPayloadBuffer
        );

        const decoder = new TextDecoder();
        document.getElementById('final-decrypted').value = decoder.decode(decryptedBuffer);

    } catch (error) {
        console.error(error);
        alert("Decryption failed.");
    }
}

// Bind Event Listeners
document.addEventListener('DOMContentLoaded', () => {
    initializeKeys();
    document.getElementById('encrypt-btn').addEventListener('click', encryptMessage);
    document.getElementById('decrypt-btn').addEventListener('click', decryptMessage);
});