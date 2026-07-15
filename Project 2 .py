from datetime import datetime

history = []


def encrypt(text, shift):
result = ""

for char in text:
if char.isalpha():
start = ord('A') if char.isupper() else ord('a')
result += chr((ord(char) - start + shift) % 26 + start)
else:
result += char

return result


def decrypt(text, shift):
return encrypt(text, -shift)


def add_history(original, encrypted, shift):
history.append({
"time": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
"original": original,
"encrypted": encrypted,
"shift": shift
})


def show_history():
if not history:
print("\nNo history available.")
return

print("\n========== ENCRYPTION HISTORY ==========")

for i, item in enumerate(history, start=1):
print(f"\nRecord {i}")
print("-" * 40)
print(f"Date & Time : {item['time']}")
print(f"Original : {item['original']}")
print(f"Encrypted : {item['encrypted']}")
print(f"Shift Key : {item['shift']}")


def save_history():
with open("history.txt", "w") as file:
file.write("SecureText Encryptor History\n")
file.write("=" * 50 + "\n\n")

for item in history:
file.write(f"Date & Time : {item['time']}\n")
file.write(f"Original : {item['original']}\n")
file.write(f"Encrypted : {item['encrypted']}\n")
file.write(f"Shift Key : {item['shift']}\n")
file.write("-" * 50 + "\n")

print("\nHistory saved successfully as history.txt")


def clear_history():
history.clear()
print("\nHistory cleared successfully.")


def menu():
print("\n" + "=" * 55)
print(" SecureText Encryptor v1.0")
print(" DecodeLabs Internship Project")
print("=" * 55)
print("1. Encrypt Text")
print("2. Decrypt Text")
print("3. View History")
print("4. Save History")
print("5. Clear History")
print("6. Exit")
print("=" * 55)


while True:

menu()

choice = input("Enter your choice: ")

if choice == "1":

text = input("\nEnter your message: ")

try:
shift = int(input("Enter Shift Key (1-25): "))

if shift < 1 or shift> 25:
    print("\nShift key must be between 1 and 25.")
    continue

    except ValueError:
    print("\nInvalid input. Please enter a number.")
    continue

    encrypted = encrypt(text, shift)

    print("\n" + "=" * 45)
    print(" ENCRYPTION SUCCESSFUL")
    print("=" * 45)
    print(f"Original Message : {text}")
    print(f"Encrypted Message: {encrypted}")
    print(f"Shift Key : {shift}")
    print(f"Time : {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}")
    print("=" * 45)

    add_history(text, encrypted, shift)

    elif choice == "2":

    text = input("\nEnter encrypted message: ")

    try:
    shift = int(input("Enter Shift Key: "))
    except ValueError:
    print("Invalid shift key.")
    continue

    decrypted = decrypt(text, shift)

    print("\n" + "=" * 45)
    print(" DECRYPTION SUCCESSFUL")
    print("=" * 45)
    print(f"Encrypted Message : {text}")
    print(f"Decrypted Message : {decrypted}")
    print("=" * 45)

    elif choice == "3":
    show_history()

    elif choice == "4":
    save_history()

    elif choice == "5":
    clear_history()

    elif choice == "6":
    print("\nThank you for using SecureText Encryptor.")
    print("Good Luck with your DecodeLabs Internship!")
    break

    else:
    print("\nInvalid choice. Please try again.")
