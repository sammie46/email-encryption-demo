import os
import json
import base64
from email import message_from_bytes, policy
from email.message import EmailMessage
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag


def print_header(title):
    # Помощна функция за ясно разделяне на стъпките в конзолата
    print("\n" + "=" * 70)
    print(" " + title)
    print("=" * 70)


def oaep_padding():
    # Настройка за RSA-OAEP (използва се за криптиране/декриптиране на AES ключа)
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def pss_padding():
    # Настройка за RSA-PSS (използва се за цифров подпис и проверка на подписа)
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def load_or_generate_rsa_keys(role_name, file_prefix):
    # Ако ключовете вече съществуват в папка keys/, ги зареждаме; иначе генерираме нови
    priv_path = "keys/" + file_prefix + "_private.pem"
    pub_path = "keys/" + file_prefix + "_public.pem"

    if os.path.exists(priv_path) and os.path.exists(pub_path):
        with open(priv_path, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(pub_path, "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())

        # Проверяваме дали заредените частен и публичен ключ наистина са двойка
        if private_key.public_key().public_numbers() != public_key.public_numbers():
            raise ValueError("Loaded public and private RSA keys do not match!")

        status = "Loaded existing keys from keys/ folder."
    else:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()

        # Записваме ключовете във формат PEM (без парола - за улеснение при демонстрация)
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pem_public = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        with open(priv_path, "wb") as f:
            f.write(pem_private)
        with open(pub_path, "wb") as f:
            f.write(pem_public)
        status = "Generated new RSA-2048 keys and saved to keys/ folder."

    numbers = public_key.public_numbers()
    print("\n--- RSA keys for " + role_name + " ---")
    print(status)
    print("Public exponent (e):", numbers.e)
    print("Modulus (n) [first 40 digits]:", str(numbers.n)[:40] + "...")

    return private_key, public_key


def main():
    os.makedirs("keys", exist_ok=True)

    try:
        # ====================================================================
        # СТЪПКА 1: Настройка на участниците и зареждане/генериране на RSA ключове
        # ====================================================================
        print_header("STEP 1: SENDER AND RECEIVER SETUP (RSA-2048 KEYS)")
        sender_email = input("Enter sender email address: ").strip()
        receiver_email = input("Enter receiver email address: ").strip()

        if sender_email == "" or receiver_email == "":
            raise ValueError("Email addresses cannot be empty.")

        sender_private, sender_public = load_or_generate_rsa_keys("Sender (" + sender_email + ")", "sender")
        receiver_private, receiver_public = load_or_generate_rsa_keys("Receiver (" + receiver_email + ")", "receiver")

        # ====================================================================
        # СТЪПКА 2: Въвеждане на имейла и цифров подпис (RSA-PSS)
        # ====================================================================
        print_header("STEP 2: SENDER - COMPOSE AND SIGN EMAIL")
        subject = input("Enter email subject: ").strip()
        message = input("Enter email message: ").strip()

        if subject == "" or message == "":
            raise ValueError("Subject and message cannot be empty.")

        # Подписваме заедно адресите, реалната тема и текста, за да защитим и метаданните
        signed_data = (
            sender_email + "\n" +
            receiver_email + "\n" +
            subject + "\n" +
            message
        ).encode("utf-8")

        signature = sender_private.sign(
            signed_data,
            pss_padding(),
            hashes.SHA256(),
        )
        signature_b64 = base64.b64encode(signature).decode("ascii")
        print("\n[OK] Email headers and body signed with Sender's RSA private key (RSA-PSS).")

        # ====================================================================
        # СТЪПКА 3: Криптиране на (тема + текст + подпис) и запис на .eml файл
        # ====================================================================
        print_header("STEP 3: SENDER - ENCRYPT AND SAVE .EML FILE")
        # Генерираме криптографски случаен 256-битов AES ключ и 12-байтов IV (nonce)
        aes_key_bytes = AESGCM.generate_key(bit_length=256)
        iv = os.urandom(12)
        print("[OK] Random AES-256 session key and 12-byte IV generated.")

        # Опаковаме реалната тема, текста и подписа заедно (истински Sign-then-Encrypt),
        # за да не може нападател да чете темата или да атакува подписа по речник
        payload = json.dumps({
            "subject": subject,
            "message": message,
            "signature": signature_b64,
        }).encode("utf-8")

        # Криптираме целия пакет със симетричния шифър AES-256-GCM
        aes = AESGCM(aes_key_bytes)
        encrypted_payload = aes.encrypt(iv, payload, None)

        # Криптираме AES сесийния ключ с публичния RSA ключ на получателя (RSA-OAEP)
        encrypted_aes_key = receiver_public.encrypt(aes_key_bytes, oaep_padding())
        encrypted_aes_key_b64 = base64.b64encode(encrypted_aes_key).decode("ascii")

        # Създаваме стандартен MIME имейл (.eml) - външният Subject е неутрален (като в RFC 9788)
        email_msg = EmailMessage()
        email_msg["From"] = sender_email
        email_msg["To"] = receiver_email
        email_msg["Subject"] = "Encrypted Email"
        email_msg.set_content(
            "-----BEGIN ENCRYPTED EMAIL-----\n"
            "Encrypted-AES-Key: " + encrypted_aes_key_b64 + "\n"
            "IV: " + iv.hex() + "\n"
            "Ciphertext: " + encrypted_payload.hex() + "\n"
            "-----END ENCRYPTED EMAIL-----\n"
        )

        eml_filename = "encrypted_email.eml"
        with open(eml_filename, "wb") as f:
            f.write(email_msg.as_bytes())

        print("[OK] Saved encrypted email to:", eml_filename)
        print("\n--- RAW .EML CONTENT (WHAT THE MAIL SERVER SEES) ---")
        print(email_msg.as_string().strip())
        print("-" * 70)

        # Пауза, за да можеш да обясниш .eml файла или да го промениш в Notepad за тест
        input("\nPress Enter to continue to RECEIVER side...")

        # ====================================================================
        # СТЪПКА 4: Получателят отваря .eml файла и декриптира AES ключа (RSA-OAEP)
        # ====================================================================
        print_header("STEP 4: RECEIVER - READ .EML AND DECRYPT AES KEY")
        file_to_open = input("Enter .eml filename to open (press Enter for 'encrypted_email.eml'): ").strip()
        if file_to_open == "":
            file_to_open = eml_filename

        with open(file_to_open, "rb") as f:
            parsed_email = message_from_bytes(f.read(), policy=policy.default)

        recv_from = parsed_email["From"].strip()
        recv_to = parsed_email["To"].strip()

        # Извличаме криптираните полета и проверяваме дали форматът на .eml файла е валиден
        fields = {}
        for line in parsed_email.get_content().splitlines():
            if ": " in line:
                k, v = line.split(": ", 1)
                fields[k.strip()] = v.strip()

        for required in ["Encrypted-AES-Key", "IV", "Ciphertext"]:
            if required not in fields:
                raise ValueError("Invalid .eml format: missing field '" + required + "'.")

        recv_enc_key_bytes = base64.b64decode(fields["Encrypted-AES-Key"])
        recv_iv_bytes = bytes.fromhex(fields["IV"])
        recv_ciphertext_bytes = bytes.fromhex(fields["Ciphertext"])

        # Декриптираме AES ключа със своя ЧАСТЕН RSA ключ
        decrypted_aes_key = receiver_private.decrypt(recv_enc_key_bytes, oaep_padding())
        print("[OK] AES-256 session key recovered using Receiver's RSA private key.")

        # ====================================================================
        # СТЪПКА 5: Получателят декриптира пакета с възстановения AES ключ (AES-GCM)
        # ====================================================================
        print_header("STEP 5: RECEIVER - DECRYPT PAYLOAD WITH AES-256-GCM")
        receiver_aes = AESGCM(decrypted_aes_key)
        decrypted_payload_bytes = receiver_aes.decrypt(
            recv_iv_bytes,
            recv_ciphertext_bytes,
            None,
        )

        # Разопаковаме реалната тема, текста и подписа от декриптирания JSON пакет
        payload_data = json.loads(decrypted_payload_bytes.decode("utf-8"))
        decrypted_subject = payload_data["subject"]
        decrypted_message = payload_data["message"]
        recv_signature_bytes = base64.b64decode(payload_data["signature"])
        print("[OK] AES-GCM integrity tag is valid. Subject, message, and signature recovered.")

        # ====================================================================
        # СТЪПКА 6: Получателят проверява цифровия подпис (RSA-PSS)
        # ====================================================================
        print_header("STEP 6: RECEIVER - VERIFY DIGITAL SIGNATURE (RSA-PSS)")
        data_to_verify = (
            recv_from + "\n" +
            recv_to + "\n" +
            decrypted_subject + "\n" +
            decrypted_message
        ).encode("utf-8")

        # Проверяваме подписа с ПУБЛИЧНИЯ RSA ключ на подателя
        sender_public.verify(
            recv_signature_bytes,
            data_to_verify,
            pss_padding(),
            hashes.SHA256(),
        )

        print("[OK] Digital signature is VALID! Sender, subject, and message were NOT modified.")
        print("\n--- FINAL DECRYPTED EMAIL ---")
        print("From   :", recv_from)
        print("To     :", recv_to)
        print("Subject:", decrypted_subject)
        print("Message:", decrypted_message)

    except InvalidTag:
        print("\nERROR: AES-GCM authentication failed! Wrong key or modified ciphertext (InvalidTag).")

    except InvalidSignature:
        print("\nERROR: Digital signature is INVALID! The sender, recipient, subject, or message was modified.")

    except (ValueError, KeyError, FileNotFoundError) as err:
        print("\nERROR: Processing failed (" + str(err) + ")!")


if __name__ == "__main__":
    main()