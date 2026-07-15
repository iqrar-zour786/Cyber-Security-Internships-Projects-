import re
from datetime import datetime

# Suspicious words
keywords = [
    "verify", "password", "bank", "login", "click",
    "urgent", "account", "limited", "winner",
    "free", "gift", "prize", "bitcoin",
    "security", "confirm", "reset", "otp"
]

# Suspicious URL patterns
url_patterns = [
    "bit.ly",
    "tinyurl",
    "goo.gl",
    "t.co",
    "http://",
    "https://"
]

history = []


def analyze(message):

    red_flags = []

    score = 0

    lower = message.lower()

    # Check suspicious keywords
    for word in keywords:

        if word in lower:

            red_flags.append(f"Suspicious keyword: {word}")

            score += 10

    # Check URLs
    urls = re.findall(r'https?://\S+', message)

    for url in urls:

        score += 15

        red_flags.append(f"URL Found: {url}")

        for pattern in url_patterns:

            if pattern in url:

                red_flags.append(f"Shortened/Suspicious URL ({pattern})")

                score += 10

    # Check IP addresses
    ip = re.findall(r'(?:\d{1,3}\.){3}\d{1,3}', message)

    if ip:

        red_flags.append("IP Address used instead of domain")

        score += 20

    # Many exclamation marks
    if message.count("!") >= 3:

        red_flags.append("Too many exclamation marks")

        score += 10

    # ALL CAPS
    if message.isupper():

        red_flags.append("Entire message is in uppercase")

        score += 10

    # Risk Level
    if score >= 60:

        level = "HIGH RISK"

    elif score >= 30:

        level = "SUSPICIOUS"

    else:

        level = "SAFE"

    return level, score, red_flags


while True:

    print("\n" + "="*55)

    print("          PHISHGUARD ANALYZER")

    print("="*55)

    print("1. Analyze Message")

    print("2. View Previous Reports")

    print("3. Exit")

    choice = input("\nSelect Option: ")

    if choice == "1":

        print("\nPaste Email or Message:\n")

        message = input("> ")

        level, score, flags = analyze(message)

        print("\nAnalysis Result")

        print("-"*45)

        print("Risk Level :", level)

        print("Risk Score :", score)

        print()

        if flags:

            print("Red Flags Found:")

            for f in flags:

                print("•", f)

        else:

            print("No phishing indicators detected.")

        history.append({
            "time": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
            "risk": level,
            "score": score,
            "flags": flags
        })

        with open("report.txt","a") as file:

            file.write("="*60+"\n")

            file.write(datetime.now().strftime("%d-%m-%Y %H:%M:%S")+"\n")

            file.write("Risk Level : "+level+"\n")

            file.write("Risk Score : "+str(score)+"\n")

            for f in flags:

                file.write(f+"\n")

            file.write("\n")

    elif choice == "2":

        if not history:

            print("\nNo reports available.")

        else:

            print("\nPrevious Reports\n")

            for item in history:

                print("="*45)

                print(item["time"])

                print("Risk :", item["risk"])

                print("Score:", item["score"])

                for f in item["flags"]:

                    print("-", f)

    elif choice == "3":

        print("\nThank you for using PhishGuard Analyzer!")

        break

    else:

        print("\nInvalid Option.")
