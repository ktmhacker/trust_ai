# seed_apps.py — threat-screening seed data (STUB, not a live feed)
# Demonstrates the detection methodology. Note as stub in README.

# Known-good publishers (allowlist)
ALLOWLIST_PUBLISHERS = {
    "com.google.android.gms": "Google LLC",
    "com.whatsapp": "WhatsApp LLC",
    "com.hdfc.bank": "HDFC Bank Ltd",
    "net.one97.paytm": "One97 Communications",
    "com.sbi.SBIFreedomPlus": "State Bank of India",
}

# Known-malware signature hashes (blocklist)
BLOCKLIST_SIGNATURES = {
    "a3f1c9e2b7...": "Joker trojan variant",
    "9d4e2f8a1c...": "SharkBot banking trojan",
}

# Dangerous permission combos (each combo -> weight, reason)
DANGEROUS_COMBOS = [
    ({"READ_SMS", "READ_CONTACTS", "INTERNET"}, 40,
     "OTP/credential-theft pattern (SMS + contacts + network)"),
    ({"BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW"}, 45,
     "Overlay-attack pattern (accessibility + draw-over-apps)"),
    ({"RECEIVE_SMS", "SEND_SMS", "INTERNET"}, 35,
     "SMS-interception/exfiltration pattern"),
    ({"REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES"}, 30,
     "Dropper/secondary-payload pattern"),
]

# Seed apps: good, bad, and the all-important spoofed lookalikes
SEED_APPS = [
    # --- Known good ---
    {"name": "WhatsApp", "package": "com.whatsapp",
     "publisher": "WhatsApp LLC", "signature": "safe001...",
     "permissions": ["READ_CONTACTS", "INTERNET", "CAMERA"],
     "source": "play_store"},
    {"name": "HDFC Bank", "package": "com.hdfc.bank",
     "publisher": "HDFC Bank Ltd", "signature": "safe002...",
     "permissions": ["INTERNET", "CAMERA", "USE_BIOMETRIC"],
     "source": "play_store"},

    # --- Spoofed banking app (THE demo opener) ---
    {"name": "HDFC Bank", "package": "com.hdfcc.bank",   # note doubled 'c'
     "publisher": "HDFC Secure Apps",                    # wrong publisher
     "signature": "unknown999...",
     "permissions": ["READ_SMS", "READ_CONTACTS", "INTERNET",
                     "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW"],
     "source": "sideload"},                              # not from store

    # --- Known malware (signature hit) ---
    {"name": "Free Video Player", "package": "com.free.videoplayer",
     "publisher": "Unknown", "signature": "a3f1c9e2b7...",  # on blocklist
     "permissions": ["READ_SMS", "SEND_SMS", "INTERNET",
                     "REQUEST_INSTALL_PACKAGES"],
     "source": "sideload"},

    # --- Suspicious-but-not-clearly-malware (lands "Suspicious") ---
    {"name": "Battery Saver Pro", "package": "com.battery.saverpro",
     "publisher": "AppDev Studios", "signature": "unknown777...",
     "permissions": ["READ_CONTACTS", "INTERNET", "QUERY_ALL_PACKAGES"],
     "source": "sideload"},

    # --- More known good (allowlisted publisher, store source) ---
    {"name": "Google Play services", "package": "com.google.android.gms",
     "publisher": "Google LLC", "signature": "safe003...",
     "permissions": ["INTERNET", "ACCESS_FINE_LOCATION", "READ_CONTACTS"],
     "source": "play_store"},
    {"name": "Paytm", "package": "net.one97.paytm",
     "publisher": "One97 Communications", "signature": "safe004...",
     "permissions": ["INTERNET", "CAMERA", "READ_SMS", "USE_BIOMETRIC"],
     "source": "play_store"},
    {"name": "YONO SBI", "package": "com.sbi.SBIFreedomPlus",
     "publisher": "State Bank of India", "signature": "safe005...",
     "permissions": ["INTERNET", "CAMERA", "USE_BIOMETRIC"],
     "source": "play_store"},

    # --- Good app from a publisher that is simply not on our allowlist ---
    # (tests that "unknown publisher" alone must NOT reach Malicious)
    {"name": "Telegram", "package": "com.telegram.messenger",
     "publisher": "Telegram FZ-LLC", "signature": "unknown101...",
     "permissions": ["INTERNET", "READ_CONTACTS", "CAMERA"],
     "source": "play_store"},

    # --- More spoofed lookalikes (each caught generically, none hardcoded) ---
    # Padded extra segment: whole-string similarity misses this, brand token
    # similarity catches it ("whatsaap" vs "whatsapp").
    {"name": "WhatsApp Messenger", "package": "com.whatsaap.messenger",
     "publisher": "WhatsApp Inc.", "signature": "unknown888...",
     "permissions": ["READ_SMS", "READ_CONTACTS", "INTERNET",
                     "RECEIVE_SMS", "SEND_SMS"],
     "source": "sideload"},
    # Homoglyph: capital I standing in for lowercase l in "Plus".
    {"name": "YONO SBI", "package": "com.sbi.SBIFreedomPIus",
     "publisher": "SBI Mobile Team", "signature": "unknown889...",
     "permissions": ["READ_SMS", "READ_CONTACTS", "INTERNET",
                     "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE"],
     "source": "third_party_store"},
    # Brand-token squat: reuses "paytm" under an unrelated package path.
    {"name": "Paytm Wallet", "package": "com.paytm.wallet",
     "publisher": "Paytm Payments Pvt", "signature": "unknown890...",
     "permissions": ["READ_SMS", "RECEIVE_SMS", "SEND_SMS", "INTERNET"],
     "source": "sideload"},

    # --- Second known-malware sample (signature blocklist hit) ---
    {"name": "System Update Service", "package": "com.system.updateservice",
     "publisher": "Unknown", "signature": "9d4e2f8a1c...",  # on blocklist
     "permissions": ["BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW",
                     "READ_SMS", "INTERNET", "REQUEST_INSTALL_PACKAGES",
                     "QUERY_ALL_PACKAGES"],
     "source": "sideload"},

    # --- Grey-area utilities (land "Suspicious") ---
    {"name": "Cleaner Master Lite", "package": "com.cleaner.masterlite",
     "publisher": "Lite Tools Inc", "signature": "unknown778...",
     "permissions": ["QUERY_ALL_PACKAGES", "REQUEST_INSTALL_PACKAGES",
                     "INTERNET"],
     "source": "third_party_store"},
    {"name": "Flash Torch HD", "package": "com.flash.torchhd",
     "publisher": "BrightApps", "signature": "unknown779...",
     "permissions": ["CAMERA", "INTERNET", "READ_CONTACTS",
                     "ACCESS_FINE_LOCATION"],
     "source": "sideload"},
]
