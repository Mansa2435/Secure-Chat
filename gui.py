import tkinter as tk
from tkinter import messagebox
from datetime import datetime
import hashlib

from cryptography.fernet import InvalidToken

from crypto_utils import (
    generate_key,
    encrypt_message,
    decrypt_message
)


# ============================================================
# COLORS
# ============================================================

BG = "#07111F"
CARD = "#0D1B2A"
CARD_2 = "#11263A"
BORDER = "#1F3B53"

TEXT = "#EAF2F8"
MUTED = "#8FA8BA"

CYAN = "#00D4FF"
GREEN = "#32E875"
RED = "#FF5C70"
YELLOW = "#FFD166"
BLUE = "#3A86FF"


# ============================================================
# GLOBAL DATA
# ============================================================

correct_key = generate_key()
wrong_key = generate_key()

encrypted_message = None
session_number = 1


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def current_time():
    return datetime.now().strftime("%H:%M:%S")


def key_fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:16].upper()


def log_event(message, event_type="INFO"):

    event_log.config(state="normal")

    if event_type == "SUCCESS":
        tag = "success"
    elif event_type == "WARNING":
        tag = "warning"
    elif event_type == "ERROR":
        tag = "error"
    else:
        tag = "info"

    event_log.insert(
        tk.END,
        f"[{current_time()}]  {message}\n",
        tag
    )

    event_log.see(tk.END)

    event_log.config(state="disabled")


def update_status(text, color):

    security_status.config(
        text=text,
        fg=color
    )


def update_key_display():

    fingerprint_value.config(
        text=key_fingerprint(correct_key)
    )


# ============================================================
# SEND / ENCRYPT
# ============================================================

def send_message():

    global encrypted_message

    message = alice_message.get(
        "1.0",
        tk.END
    ).strip()

    if not message:

        messagebox.showwarning(
            "Empty Message",
            "Alice must enter a message first."
        )

        return

    encrypted_message = encrypt_message(
        message,
        correct_key
    )

    ciphertext_box.config(
        state="normal"
    )

    ciphertext_box.delete(
        "1.0",
        tk.END
    )

    ciphertext_box.insert(
        tk.END,
        encrypted_message.decode()
    )

    ciphertext_box.config(
        state="disabled"
    )


    bob_message.config(
        state="normal"
    )

    bob_message.delete(
        "1.0",
        tk.END
    )

    bob_message.config(
        state="disabled"
    )


    message_size_value.config(
        text=f"{len(message.encode())} bytes"
    )

    cipher_size_value.config(
        text=f"{len(encrypted_message)} bytes"
    )

    channel_status_value.config(
        text="ENCRYPTED",
        fg=GREEN
    )

    integrity_value.config(
        text="PROTECTED",
        fg=GREEN
    )

    wrong_result.config(
        text="NOT TESTED",
        fg=MUTED
    )

    tamper_result.config(
        text="NOT TESTED",
        fg=MUTED
    )

    update_status(
        "● MESSAGE ENCRYPTED",
        GREEN
    )

    log_event(
        "Alice encrypted and transmitted a message.",
        "SUCCESS"
    )


# ============================================================
# DECRYPT
# ============================================================

def decrypt_for_bob():

    if encrypted_message is None:

        messagebox.showwarning(
            "No Message",
            "Alice must send a message first."
        )

        return

    try:

        decrypted = decrypt_message(
            encrypted_message,
            correct_key
        )

        bob_message.config(
            state="normal"
        )

        bob_message.delete(
            "1.0",
            tk.END
        )

        bob_message.insert(
            tk.END,
            decrypted
        )

        bob_message.config(
            state="disabled"
        )

        update_status(
            "● DECRYPTION SUCCESSFUL",
            GREEN
        )

        log_event(
            "Bob successfully decrypted the message using the correct key.",
            "SUCCESS"
        )

    except InvalidToken:

        update_status(
            "● DECRYPTION FAILED",
            RED
        )

        log_event(
            "Message decryption failed.",
            "ERROR"
        )


# ============================================================
# WRONG KEY TEST
# ============================================================

def wrong_key_attack():

    if encrypted_message is None:

        messagebox.showwarning(
            "No Message",
            "Encrypt a message before running the test."
        )

        return

    log_event(
        "Wrong-key attack started.",
        "WARNING"
    )

    try:

        decrypt_message(
            encrypted_message,
            wrong_key
        )

        wrong_result.config(
            text="FAILED",
            fg=RED
        )

        update_status(
            "● TEST FAILED",
            RED
        )

        log_event(
            "Unexpected result: wrong key was accepted.",
            "ERROR"
        )

    except InvalidToken:

        wrong_result.config(
            text="BLOCKED",
            fg=GREEN
        )

        update_status(
            "● WRONG KEY BLOCKED",
            GREEN
        )

        log_event(
            "Unauthorized decryption attempt blocked.",
            "SUCCESS"
        )


# ============================================================
# TAMPERING TEST
# ============================================================

def tamper_attack():

    if encrypted_message is None:

        messagebox.showwarning(
            "No Message",
            "Encrypt a message before running the test."
        )

        return

    log_event(
        "Ciphertext tampering simulation started.",
        "WARNING"
    )

    tampered = bytearray(
        encrypted_message
    )

    # Modify one bit
    tampered[20] ^= 1

    tampered = bytes(
        tampered
    )

    try:

        decrypt_message(
            tampered,
            correct_key
        )

        tamper_result.config(
            text="FAILED",
            fg=RED
        )

        integrity_value.config(
            text="COMPROMISED",
            fg=RED
        )

        update_status(
            "● TEST FAILED",
            RED
        )

        log_event(
            "Unexpected result: modified ciphertext was accepted.",
            "ERROR"
        )

    except InvalidToken:

        tamper_result.config(
            text="DETECTED",
            fg=GREEN
        )

        integrity_value.config(
            text="TAMPERING DETECTED",
            fg=YELLOW
        )

        update_status(
            "● TAMPERING DETECTED",
            YELLOW
        )

        log_event(
            "Modified ciphertext detected and rejected.",
            "SUCCESS"
        )


# ============================================================
# CLEAR MESSAGE FIELDS
# ============================================================

def clear_message_fields():

    global encrypted_message

    encrypted_message = None

    alice_message.delete(
        "1.0",
        tk.END
    )

    ciphertext_box.config(
        state="normal"
    )

    ciphertext_box.delete(
        "1.0",
        tk.END
    )

    ciphertext_box.config(
        state="disabled"
    )

    bob_message.config(
        state="normal"
    )

    bob_message.delete(
        "1.0",
        tk.END
    )

    bob_message.config(
        state="disabled"
    )

    message_size_value.config(
        text="0 bytes"
    )

    cipher_size_value.config(
        text="0 bytes"
    )

    channel_status_value.config(
        text="WAITING",
        fg=MUTED
    )

    integrity_value.config(
        text="NOT VERIFIED",
        fg=MUTED
    )


# ============================================================
# RESET LAB
# ============================================================

def reset_lab():

    clear_message_fields()

    wrong_result.config(
        text="NOT TESTED",
        fg=MUTED
    )

    tamper_result.config(
        text="NOT TESTED",
        fg=MUTED
    )

    update_status(
        "● SYSTEM READY",
        GREEN
    )

    log_event(
        "Security laboratory reset.",
        "INFO"
    )


# ============================================================
# GENERATE NEW KEY
# ============================================================

def rotate_key():

    global correct_key
    global wrong_key
    global encrypted_message
    global session_number

    correct_key = generate_key()
    wrong_key = generate_key()

    encrypted_message = None

    session_number += 1

    session_value.config(
        text=f"SESSION-{session_number:03}"
    )

    update_key_display()

    clear_message_fields()

    wrong_result.config(
        text="NOT TESTED",
        fg=MUTED
    )

    tamper_result.config(
        text="NOT TESTED",
        fg=MUTED
    )

    update_status(
        "● NEW SECURE SESSION",
        CYAN
    )

    log_event(
        "New encryption key generated.",
        "INFO"
    )


# ============================================================
# MAIN WINDOW
# ============================================================

root = tk.Tk()

root.title(
    "SecureChat | Cryptography Security Laboratory"
)

root.geometry(
    "1250x800"
)

root.minsize(
    900,
    650
)

root.configure(
    bg=BG
)


# ============================================================
# SCROLLABLE WINDOW
# ============================================================

canvas = tk.Canvas(
    root,
    bg=BG,
    highlightthickness=0
)

scrollbar = tk.Scrollbar(
    root,
    orient="vertical",
    command=canvas.yview
)

main_container = tk.Frame(
    canvas,
    bg=BG
)


canvas_window = canvas.create_window(
    (0, 0),
    window=main_container,
    anchor="nw"
)


canvas.configure(
    yscrollcommand=scrollbar.set
)


canvas.pack(
    side="left",
    fill="both",
    expand=True
)


scrollbar.pack(
    side="right",
    fill="y"
)


def update_scroll_region(event=None):

    canvas.configure(
        scrollregion=canvas.bbox("all")
    )


main_container.bind(
    "<Configure>",
    update_scroll_region
)


def resize_main_container(event):

    canvas.itemconfig(
        canvas_window,
        width=event.width
    )


canvas.bind(
    "<Configure>",
    resize_main_container
)


def mouse_scroll(event):

    canvas.yview_scroll(
        int(-1 * (event.delta / 120)),
        "units"
    )


root.bind_all(
    "<MouseWheel>",
    mouse_scroll
)


# ============================================================
# HEADER
# ============================================================

header = tk.Frame(
    main_container,
    bg=BG
)

header.pack(
    fill="x",
    padx=35,
    pady=(20, 10)
)


header_left = tk.Frame(
    header,
    bg=BG
)

header_left.pack(
    side="left"
)


tk.Label(
    header_left,
    text="SECURECHAT",
    bg=BG,
    fg=CYAN,
    font=("Segoe UI", 25, "bold")
).pack(
    anchor="w"
)


tk.Label(
    header_left,
    text="Authenticated Encrypted Communication Laboratory",
    bg=BG,
    fg=MUTED,
    font=("Segoe UI", 10)
).pack(
    anchor="w"
)


security_status = tk.Label(
    header,
    text="● SYSTEM READY",
    bg=BG,
    fg=GREEN,
    font=("Segoe UI", 11, "bold")
)

security_status.pack(
    side="right"
)


# ============================================================
# SESSION INFO BAR
# ============================================================

info_bar = tk.Frame(
    main_container,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

info_bar.pack(
    fill="x",
    padx=35,
    pady=8
)


def create_info_item(parent, heading, value):

    frame = tk.Frame(
        parent,
        bg=CARD
    )

    frame.pack(
        side="left",
        expand=True,
        fill="x",
        padx=15,
        pady=10
    )

    tk.Label(
        frame,
        text=heading,
        bg=CARD,
        fg=MUTED,
        font=("Segoe UI", 8, "bold")
    ).pack()

    label = tk.Label(
        frame,
        text=value,
        bg=CARD,
        fg=TEXT,
        font=("Segoe UI", 10, "bold")
    )

    label.pack()

    return label


session_value = create_info_item(
    info_bar,
    "SESSION",
    "SESSION-001"
)


algorithm_value = create_info_item(
    info_bar,
    "ENCRYPTION",
    "FERNET"
)


mode_value = create_info_item(
    info_bar,
    "MODE",
    "AUTHENTICATED"
)


fingerprint_value = create_info_item(
    info_bar,
    "KEY FINGERPRINT",
    key_fingerprint(correct_key)
)


rotate_button = tk.Button(
    info_bar,
    text="Generate New Key",
    command=rotate_key,
    bg=BLUE,
    fg="white",
    activebackground=CYAN,
    activeforeground=BG,
    relief="flat",
    font=("Segoe UI", 9, "bold"),
    padx=15,
    pady=7,
    cursor="hand2"
)

rotate_button.pack(
    side="right",
    padx=20
)


# ============================================================
# ALICE AND BOB
# ============================================================

communication_frame = tk.Frame(
    main_container,
    bg=BG
)

communication_frame.pack(
    fill="x",
    padx=35,
    pady=8
)


# ============================================================
# ALICE
# ============================================================

alice_card = tk.Frame(
    communication_frame,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

alice_card.pack(
    side="left",
    fill="both",
    expand=True,
    padx=(0, 8)
)


tk.Label(
    alice_card,
    text="ALICE  •  SENDER",
    bg=CARD,
    fg=CYAN,
    font=("Segoe UI", 13, "bold")
).pack(
    anchor="w",
    padx=18,
    pady=(15, 3)
)


tk.Label(
    alice_card,
    text="Compose a confidential message",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 9)
).pack(
    anchor="w",
    padx=18
)


alice_message = tk.Text(
    alice_card,
    height=4,
    bg=CARD_2,
    fg=TEXT,
    insertbackground=TEXT,
    relief="flat",
    font=("Segoe UI", 10),
    padx=10,
    pady=10
)

alice_message.pack(
    fill="x",
    padx=18,
    pady=12
)


send_button = tk.Button(
    alice_card,
    text="ENCRYPT & SEND",
    command=send_message,
    bg=CYAN,
    fg=BG,
    activebackground=GREEN,
    relief="flat",
    font=("Segoe UI", 10, "bold"),
    padx=20,
    pady=8,
    cursor="hand2"
)

send_button.pack(
    pady=(0, 15)
)


# ============================================================
# BOB
# ============================================================

bob_card = tk.Frame(
    communication_frame,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

bob_card.pack(
    side="left",
    fill="both",
    expand=True,
    padx=(8, 0)
)


tk.Label(
    bob_card,
    text="BOB  •  RECEIVER",
    bg=CARD,
    fg=GREEN,
    font=("Segoe UI", 13, "bold")
).pack(
    anchor="w",
    padx=18,
    pady=(15, 3)
)


tk.Label(
    bob_card,
    text="Authenticated decrypted output",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 9)
).pack(
    anchor="w",
    padx=18
)


bob_message = tk.Text(
    bob_card,
    height=4,
    bg=CARD_2,
    fg=GREEN,
    relief="flat",
    font=("Segoe UI", 10),
    padx=10,
    pady=10,
    state="disabled"
)

bob_message.pack(
    fill="x",
    padx=18,
    pady=12
)


decrypt_button = tk.Button(
    bob_card,
    text="DECRYPT MESSAGE",
    command=decrypt_for_bob,
    bg=GREEN,
    fg=BG,
    activebackground=CYAN,
    relief="flat",
    font=("Segoe UI", 10, "bold"),
    padx=20,
    pady=8,
    cursor="hand2"
)

decrypt_button.pack(
    pady=(0, 15)
)


# ============================================================
# SECURE COMMUNICATION CHANNEL
# ============================================================

channel_card = tk.Frame(
    main_container,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

channel_card.pack(
    fill="x",
    padx=35,
    pady=8
)


tk.Label(
    channel_card,
    text="SECURE COMMUNICATION CHANNEL",
    bg=CARD,
    fg=CYAN,
    font=("Segoe UI", 11, "bold")
).pack(
    anchor="w",
    padx=18,
    pady=(12, 3)
)


ciphertext_box = tk.Text(
    channel_card,
    height=3,
    bg=CARD_2,
    fg=YELLOW,
    relief="flat",
    font=("Consolas", 9),
    padx=10,
    pady=8,
    state="disabled"
)

ciphertext_box.pack(
    fill="x",
    padx=18,
    pady=8
)


channel_info = tk.Frame(
    channel_card,
    bg=CARD
)

channel_info.pack(
    fill="x",
    padx=18,
    pady=(0, 12)
)


tk.Label(
    channel_info,
    text="PLAINTEXT:",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 8, "bold")
).pack(
    side="left"
)


message_size_value = tk.Label(
    channel_info,
    text="0 bytes",
    bg=CARD,
    fg=TEXT
)

message_size_value.pack(
    side="left",
    padx=(5, 25)
)


tk.Label(
    channel_info,
    text="CIPHERTEXT:",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 8, "bold")
).pack(
    side="left"
)


cipher_size_value = tk.Label(
    channel_info,
    text="0 bytes",
    bg=CARD,
    fg=TEXT
)

cipher_size_value.pack(
    side="left",
    padx=(5, 25)
)


tk.Label(
    channel_info,
    text="STATUS:",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 8, "bold")
).pack(
    side="left"
)


channel_status_value = tk.Label(
    channel_info,
    text="WAITING",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 8, "bold")
)

channel_status_value.pack(
    side="left",
    padx=(5, 25)
)


tk.Label(
    channel_info,
    text="INTEGRITY:",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 8, "bold")
).pack(
    side="left"
)


integrity_value = tk.Label(
    channel_info,
    text="NOT VERIFIED",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 8, "bold")
)

integrity_value.pack(
    side="left",
    padx=5
)


# ============================================================
# BOTTOM SECTION
# ============================================================

bottom_frame = tk.Frame(
    main_container,
    bg=BG
)

bottom_frame.pack(
    fill="both",
    expand=True,
    padx=35,
    pady=(8, 35)
)


# ============================================================
# SECURITY ATTACK LAB
# ============================================================

attack_card = tk.Frame(
    bottom_frame,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

attack_card.pack(
    side="left",
    fill="both",
    expand=True,
    padx=(0, 8)
)


tk.Label(
    attack_card,
    text="SECURITY ATTACK LAB",
    bg=CARD,
    fg=YELLOW,
    font=("Segoe UI", 11, "bold")
).pack(
    anchor="w",
    padx=18,
    pady=(15, 5)
)


tk.Label(
    attack_card,
    text="Test how authenticated encryption responds to attacks.",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 9)
).pack(
    anchor="w",
    padx=18
)


# WRONG KEY RESULT

wrong_frame = tk.Frame(
    attack_card,
    bg=CARD_2
)

wrong_frame.pack(
    fill="x",
    padx=18,
    pady=(12, 6)
)


tk.Label(
    wrong_frame,
    text="Incorrect Key Attack",
    bg=CARD_2,
    fg=TEXT,
    font=("Segoe UI", 9, "bold")
).pack(
    side="left",
    padx=10,
    pady=10
)


wrong_result = tk.Label(
    wrong_frame,
    text="NOT TESTED",
    bg=CARD_2,
    fg=MUTED,
    font=("Segoe UI", 9, "bold")
)

wrong_result.pack(
    side="right",
    padx=10
)


wrong_button = tk.Button(
    attack_card,
    text="RUN WRONG-KEY TEST",
    command=wrong_key_attack,
    bg=BLUE,
    fg="white",
    activebackground=CYAN,
    relief="flat",
    font=("Segoe UI", 9, "bold"),
    cursor="hand2"
)

wrong_button.pack(
    fill="x",
    padx=18,
    pady=4
)


# TAMPERING RESULT

tamper_frame = tk.Frame(
    attack_card,
    bg=CARD_2
)

tamper_frame.pack(
    fill="x",
    padx=18,
    pady=(12, 6)
)


tk.Label(
    tamper_frame,
    text="Ciphertext Tampering",
    bg=CARD_2,
    fg=TEXT,
    font=("Segoe UI", 9, "bold")
).pack(
    side="left",
    padx=10,
    pady=10
)


tamper_result = tk.Label(
    tamper_frame,
    text="NOT TESTED",
    bg=CARD_2,
    fg=MUTED,
    font=("Segoe UI", 9, "bold")
)

tamper_result.pack(
    side="right",
    padx=10
)


tamper_button = tk.Button(
    attack_card,
    text="RUN TAMPERING TEST",
    command=tamper_attack,
    bg=RED,
    fg="white",
    activebackground=YELLOW,
    relief="flat",
    font=("Segoe UI", 9, "bold"),
    cursor="hand2"
)

tamper_button.pack(
    fill="x",
    padx=18,
    pady=4
)


reset_button = tk.Button(
    attack_card,
    text="RESET LAB",
    command=reset_lab,
    bg=CARD_2,
    fg=TEXT,
    activebackground=BORDER,
    activeforeground=TEXT,
    relief="flat",
    font=("Segoe UI", 9),
    cursor="hand2"
)

reset_button.pack(
    fill="x",
    padx=18,
    pady=(15, 18)
)


# ============================================================
# SECURITY EVENT LOG
# ============================================================

log_card = tk.Frame(
    bottom_frame,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

log_card.pack(
    side="left",
    fill="both",
    expand=True,
    padx=(8, 0)
)


tk.Label(
    log_card,
    text="SECURITY EVENT LOG",
    bg=CARD,
    fg=CYAN,
    font=("Segoe UI", 11, "bold")
).pack(
    anchor="w",
    padx=18,
    pady=(15, 5)
)


tk.Label(
    log_card,
    text="Live record of encryption, decryption and security tests.",
    bg=CARD,
    fg=MUTED,
    font=("Segoe UI", 9)
).pack(
    anchor="w",
    padx=18
)


event_log = tk.Text(
    log_card,
    height=12,
    bg="#050C14",
    fg=TEXT,
    relief="flat",
    font=("Consolas", 9),
    state="disabled",
    padx=10,
    pady=10
)

event_log.pack(
    fill="both",
    expand=True,
    padx=18,
    pady=(12, 18)
)


event_log.tag_config(
    "success",
    foreground=GREEN
)

event_log.tag_config(
    "warning",
    foreground=YELLOW
)

event_log.tag_config(
    "error",
    foreground=RED
)

event_log.tag_config(
    "info",
    foreground=CYAN
)


# ============================================================
# INITIAL EVENTS
# ============================================================

log_event(
    "SecureChat laboratory initialized.",
    "INFO"
)

log_event(
    "Authenticated encryption key generated.",
    "SUCCESS"
)

log_event(
    "Waiting for Alice to send a message.",
    "INFO"
)


# ============================================================
# START PROGRAM
# ============================================================

root.mainloop()