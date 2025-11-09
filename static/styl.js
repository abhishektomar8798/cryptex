async function encryptMessage() {
    const message = document.getElementById("message").value.trim();
    const algo = document.getElementById("algo").value;
    const recipient = document.getElementById("recipient").value.trim();

    if (!message) {
        alert("Please enter a message.");
        return;
    }

    const res = await fetch("/api/encrypt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ algo, message, recipient })
    });

    const data = await res.json();
    if (data.success) {
        document.getElementById("encrypted").innerText = data.encrypted;
    } else {
        alert("Encryption failed: " + (data.error || "unknown error"));
    }
}

async function decryptMessage() {
    const encrypted = document.getElementById("encrypted_input").value.trim();
    const algo = document.getElementById("algo_decrypt").value;

    if (!encrypted) {
        alert("Please paste encrypted text.");
        return;
    }

    const res = await fetch("/api/decrypt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ algo, encrypted })
    });

    const data = await res.json();
    if (data.success) {
        document.getElementById("decrypted").innerText = data.decrypted;
    } else {
        alert("Decryption failed: " + (data.error || "unknown error"));
    }
}
