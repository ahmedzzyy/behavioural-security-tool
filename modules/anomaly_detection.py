def detect(sequences):
    print("→ Running Isolation Forest (mock).")

    if ("READ_CONTACTS", "CONNECT_REMOTE_SERVER") in sequences:
        return {"verdict": "Suspicious", "score": 0.89}
    else:
        return {"verdict": "Benign", "score": 0.12}
