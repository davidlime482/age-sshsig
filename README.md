# age-sshsig
Python script for encrypting/decrypting and signing/verifying age files/armored text signed by SSH at the same time. You need Python 3, age and OpenSSH installed to run this. 

# Why this exists 

I'm trying to move people off PGP and after going through the whole thing about security, complexity, ease-of-use, the only thing left of substance from the PGP supporters is that it is more steps to encrypt a file with age and sign it with SSH. 

The only thing worse than PGP is that you need to deal with both .age and .sig files/armored age and ssh signature text rather than one file/armored text which contains both. The only way around this I can see is defining another new format. Also currently it exposes the signature even if you aren't an intended recipient. Defining a new format would allow that to be fixed by containing the signature in the encrypted content. 


``` 
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def confirm_overwrite(paths: list[Path]) -> None:
    if any(path.exists() for path in paths):
        confirm = input("Output exists. Overwrite? [y/N] ")
        if not confirm or confirm[0] not in "yY":
            print("Cancelled.")
            raise SystemExit(1)


def copy_to_clipboard(text: str) -> bool:
    candidates = []

    if sys.platform == "darwin":
        candidates = [["pbcopy"]]
    elif os.name == "nt":
        candidates = [["clip"]]
    else:
        candidates = [
            ["wl-copy"],
            ["xclip", "-selection", "clipboard"],
            ["xsel", "--clipboard", "--input"],
        ]

    for command in candidates:
        if shutil.which(command[0]):
            try:
                subprocess.run(
                    command,
                    input=text,
                    text=True,
                    check=True,
                )
                print("Copied to clipboard.")
                return True
            except subprocess.CalledProcessError:
                pass

    print("No working clipboard command found; copy the text manually.")
    return False


def read_block_until(end_marker: str, description: str) -> str:
    print(f"Paste {description}.")
    lines = []

    while True:
        line = input()
        lines.append(line)
        if line.strip() == end_marker:
            break

    return "\n".join(lines) + "\n"


def signature_for_file(encrypted_file: Path, signing_key: Path) -> str:
    subprocess.run(
        [
            "ssh-keygen", "-Y", "sign",
            "-f", str(signing_key),
            "-n", "file",
            str(encrypted_file),
        ],
        check=True,
    )
    return Path(f"{encrypted_file}.sig").read_text(encoding="utf-utf-8")


def armored_output_menu(age_armor: str, ssh_signature: str) -> None:
    while True:
        print("\n1. Copy age armor")
        print("2. Copy SSH signature")
        print("3. Return to mode selection")
        print("4. Exit")
        choice = input("Choose: ").strip()

        if choice == "1":
            copy_to_clipboard(age_armor)
        elif choice == "2":
            copy_to_clipboard(ssh_signature)
        elif choice == "3":
            return
        elif choice == "4":
            raise SystemExit(0)
        else:
            print("Choose 1, 2, 3, or 4.")


def encrypt_file() -> None:
    input_path = Path(input("File to encrypt: "))
    if not input_path.is_file():
        fail(f"File not found: {input_path}")

    recipient = input("Recipient (age1... or SSH public-key file): ").strip()
    if not recipient:
        fail("Recipient is required.")

    signing_key = Path(input("OpenSSH signing private-key path: "))
    if not signing_key.is_file():
        fail(f"Signing key not found: {signing_key}")

    default_output = f"{input_path}.age"
    output = Path(input(f"Output basename [{default_output}]: ").strip() or default_output)
    if not str(output).endswith(".age"):
        output = Path(f"{output}.age")
    sig_output = Path(f"{output}.sig")

    confirm_overwrite([output, sig_output])
    output.parent.mkdir(parents=True, exist_ok=True)

    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            encrypted_file = Path(temp_dir) / "encrypted.age"
            subprocess.run(
                ["age", "-r", recipient, "-o", str(encrypted_file), str(input_path)],
                check=True,
            )
            subprocess.run(
                [
                    "ssh-keygen", "-Y", "sign",
                    "-f", str(signing_key),
                    "-n", "file",
                    str(encrypted_file),
                ],
                check=True,
            )

            shutil.copy2(encrypted_file, output)
            shutil.copy2(Path(f"{encrypted_file}.sig"), sig_output)

    except subprocess.CalledProcessError:
        fail("Encryption or signing failed.")

    print(f"Created:\n  {output}\n  {sig_output}")


def verify_signature(
    encrypted_file: Path,
    signature_file: Path,
    allowed_signers: Path,
    signer: str,
) -> None:
    with encrypted_file.open("rb") as signed_data:
        subprocess.run(
            [
                "ssh-keygen", "-Y", "verify",
                "-f", str(allowed_signers),
                "-I", signer,
                "-n", "file",
                "-s", str(signature_file),
            ],
            stdin=signed_data,
            check=True,
        )


def decrypt_file() -> None:
    encrypted_path = Path(input("Encrypted .age file: "))
    if not encrypted_path.is_file():
        fail(f"File not found: {encrypted_path}")

    sig_path = Path(f"{encrypted_path}.sig")
    if not sig_path.is_file():
        fail(f"Signature not found: {sig_path}")

    allowed_signers = Path(input("SSH allowed_signers file: "))
    if not allowed_signers.is_file():
        fail(f"Allowed signers file not found: {allowed_signers}")

    signer = input("Signer principal from allowed_signers: ").strip()
    if not signer:
        fail("Signer principal is required.")

    identity = Path(input("age identity file: "))
    if not identity.is_file():
        fail(f"Identity file not found: {identity}")

    default_output = encrypted_path.with_suffix("")
    output = Path(input(f"Decrypted output [{default_output}]: ").strip() or str(default_output))
    confirm_overwrite([output])
    output.parent.mkdir(parents=True, exist_ok=True)

    staged_output = None
    try:
        fd, staged_name = tempfile.mkstemp(prefix=".decrypted-output.", dir=output.parent)
        os.close(fd)
        staged_output = Path(staged_name)

        verify_signature(encrypted_path, sig_path, allowed_signers, signer)
        subprocess.run(
            [
                "age", "-d",
                "-i", str(identity),
                "-o", str(staged_output),
                str(encrypted_path),
            ],
            check=True,
        )

        os.replace(staged_output, output)
        staged_output = None

    except subprocess.CalledProcessError:
        fail("Signature verification or decryption failed.")
    finally:
        if staged_output is not None:
            staged_output.unlink(missing_ok=True)

    print(f"Verified signature and decrypted to:\n  {output}")


def encrypt_plaintext_to_armor() -> None:
    recipient = input("Recipient (age1... or SSH public-key file): ").strip()
    if not recipient:
        fail("Recipient is required.")

    signing_key = Path(input("OpenSSH signing private-key path: "))
    if not signing_key.is_file():
        fail(f"Signing key not found: {signing_key}")

    plaintext = input("Plaintext to encrypt: ")

    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_dir_path = Path(temp_dir)
            encrypted_file = temp_dir_path / "encrypted.age"

            result = subprocess.run(
                ["age", "-a", "-r", recipient],
                input=plaintext,
                text=True,
                capture_output=True,
                check=True,
            )
            age_armor = result.stdout
            encrypted_file.write_text(age_armor, encoding="utf-8")

            subprocess.run(
                [
                    "ssh-keygen", "-Y", "sign",
                    "-f", str(signing_key),
                    "-n", "file",
                    str(encrypted_file),
                ],
                check=True,
            )
            ssh_signature = Path(f"{encrypted_file}.sig").read_text(encoding="utf-8")

    except subprocess.CalledProcessError:
        fail("Encryption or signing failed.")

    print("\nAge armor:\n")
    print(age_armor)
    print("SSH signature:\n")
    print(ssh_signature)
    armored_output_menu(age_armor, ssh_signature)


def decrypt_pasted_armor() -> None:
    allowed_signers = Path(input("SSH allowed_signers file: "))
    if not allowed_signers.is_file():
        fail(f"Allowed signers file not found: {allowed_signers}")

    signer = input("Signer principal from allowed_signers: ").strip()
    if not signer:
        fail("Signer principal is required.")

    identity = Path(input("age identity file: "))
    if not identity.is_file():
        fail(f"Identity file not found: {identity}")

    age_armor = read_block_until(
        "-----END AGE ENCRYPTED FILE-----",
        "the complete age armor",
    )
    ssh_signature = read_block_until(
        "-----END SSH SIGNATURE-----",
        "the complete SSH signature",
    )

    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_dir_path = Path(temp_dir)
            encrypted_file = temp_dir_path / "pasted.age"
            signature_file = temp_dir_path / "pasted.age.sig"
            decrypted_file = temp_dir_path / "decrypted.txt"

            encrypted_file.write_text(age_armor, encoding="utf-8")
            signature_file.write_text(ssh_signature, encoding="utf-8")

            verify_signature(encrypted_file, signature_file, allowed_signers, signer)
            subprocess.run(
                [
                    "age", "-d",
                    "-i", str(identity),
                    "-o", str(decrypted_file),
                    str(encrypted_file),
                ],
                check=True,
            )

            plaintext = decrypted_file.read_text(encoding="utf-8")

    except subprocess.CalledProcessError:
        fail("Signature verification or decryption failed.")

    print("\nDecrypted plaintext:\n")
    print(plaintext)


def main() -> None:
    for command in ("age", "ssh-keygen"):
        if shutil.which(command) is None:
            fail(f"Required command not found: {command}")

    while True:
        print("\nModes:")
        print("1. Encrypt a file")
        print("2. Decrypt a file")
        print("3. Encrypt plaintext to armored text")
        print("4. Decrypt pasted armored text")
        print("5. Exit")

        choice = input("Choose: ").strip()

        if choice == "1":
            encrypt_file()
        elif choice == "2":
            decrypt_file()
        elif choice == "3":
            encrypt_plaintext_to_armor()
        elif choice == "4":
            decrypt_pasted_armor()
        elif choice == "5":
            return
        else:
            print("Choose 1, 2, 3, 4, or 5.")


if __name__ == "__main__":
    main()
```
