def generate(result, static_data):
    print("→ Generating explainable result.")

    if result["verdict"] == "Suspicious":
        return (
            f"\n[!] Verdict: {result['verdict']} (Score: {result['score']})\n"
            "Reason: App accessed contacts and established a remote connection.\n"
            "Suggested Action: Revoke INTERNET permission or uninstall app.\n"
        )

    return f"\n[+] Verdict: {result['verdict']} (Score: {result['score']})\nNo abnormal behavior detected.\n"
