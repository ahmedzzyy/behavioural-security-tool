def run(apk_path):
    print("→ Extracting manifest details with Androguard (mock).")

    return {
        "permissions": ["READ_CONTACTS", "INTERNET"],
        "activities": ["MainActivity"],
    }
