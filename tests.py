import hashlib
import os
import struct
import subprocess

from des_core import encrypt_block
from modes import cbc_decrypt, cbc_encrypt, cbc_mac

TEST_DIR = "test_files"
KEY_ENC = "0123456789ABCDEF"  # ключ для шифрування (валідна непарна парність)
KEY_MAC = "133457799BBCDFF1"  # окремий ключ для MAC
KEY_OTHER = "0E329232EA6D0D73"  # чужий ключ для негативного тесту


def sha256_file(path):
    """Обчислює SHA-256 геш файлу."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def run_cli(*args):
    """Запускає програму через run.sh і повертає (returncode, stdout, stderr)."""
    proc = subprocess.run(
        ["sh", "run.sh", *args],
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def make_sample_bmp(width=16, height=16):
    """Генерує коректне 24-бітне зображення BMP для двійкового тесту."""
    row_size = width * 3  # для 16 пікселів кратне 4 байтам, вирівнювання не потрібне
    pixel_size = row_size * height
    file_size = 54 + pixel_size

    file_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib_header = struct.pack(
        "<IIIHHIIIIII",
        40, width, height, 1, 24, 0, pixel_size, 2835, 2835, 0, 0,
    )

    pixels = bytearray()
    for y in range(height):
        for x in range(width):
            b = (x * 16) % 256
            g = (y * 16) % 256
            r = ((x + y) * 8) % 256
            pixels.extend((b, g, r))

    return file_header + dib_header + bytes(pixels)


def test_vectors():
    print("=== 1. Перевірка тестових векторів ===")

    # Вектор 1: один блок DES
    c1 = encrypt_block(bytes.fromhex("0123456789ABCDEF"), bytes.fromhex("133457799BBCDFF1"))
    assert c1.hex().upper() == "85E813540F0AB405"
    print(f"Вектор 1 (DES блок):       OK -> {c1.hex().upper()}")

    # Вектор 2: один блок FIPS 81
    c2 = encrypt_block(b"Now is t", bytes.fromhex("0123456789ABCDEF"))
    assert c2.hex().upper() == "3FA40E8A984D4815"
    print(f"Вектор 2 (FIPS 81 блок):   OK -> {c2.hex().upper()}")

    # Вектор 3: ланцюжок CBC (FIPS 81)
    iv = bytes.fromhex("1234567890ABCDEF")
    msg = b"Now is the time for all "
    key = bytes.fromhex("0123456789ABCDEF")
    ct_cbc = cbc_encrypt(msg, key, iv=iv)
    expected_24 = "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6"
    assert ct_cbc[8:32].hex().upper() == expected_24
    assert cbc_decrypt(ct_cbc, key) == msg
    print(f"Вектор 3 (CBC перші 24Б):  OK -> {ct_cbc[8:32].hex().upper()}")

    # Вектор 4: MAC фрази
    mac1 = cbc_mac(msg, key).hex().upper()
    assert mac1 == "11B27D834A55577B"
    print(f"Вектор 4 (MAC фрази):      OK -> {mac1}")

    # Вектор 5: MAC порожнього файлу
    mac_empty = cbc_mac(b"", key).hex().upper()
    assert mac_empty == "086F9A1D74C94D4E"
    print(f"Вектор 5 (MAC порожнього): OK -> {mac_empty}\n")


def test_roundtrip_files():
    print("=== 2. Обов'язкові тести enc -> dec (звірка SHA-256) ===")
    os.makedirs(TEST_DIR, exist_ok=True)

    cases = [
        ("empty.bin", b""),
        ("one_byte.bin", b"A"),
        ("exact_8_bytes.bin", b"12345678"),
        ("len_8k_plus_1.bin", b"B" * 25),  # 8 * 3 + 1 = 25 байтів
        ("image.bmp", make_sample_bmp()),
        ("cyrillic.txt", "Привіт! Тестуємо шифрування DES-CBC для кирилиці: ї, є, ґ, і.\n".encode("utf-8")),
    ]

    for filename, content in cases:
        orig_path = os.path.join(TEST_DIR, filename)
        enc_path = orig_path + ".enc"
        dec_path = orig_path + ".dec"

        with open(orig_path, "wb") as f:
            f.write(content)

        code_enc, _, err_enc = run_cli("enc", KEY_ENC, orig_path, enc_path)
        assert code_enc == 0, f"Помилка enc на {filename}: {err_enc}"

        code_dec, _, err_dec = run_cli("dec", KEY_ENC, enc_path, dec_path)
        assert code_dec == 0, f"Помилка dec на {filename}: {err_dec}"

        h_orig = sha256_file(orig_path)
        h_dec = sha256_file(dec_path)
        assert h_orig == h_dec, f"SHA-256 не збігається для {filename}!"

        enc_size = os.path.getsize(enc_path)
        print(
            f"{filename:<18} | {len(content):>4}Б -> {enc_size:>4}Б | "
            f"SHA-256: {h_orig[:16]}... == {h_dec[:16]}... | OK"
        )
    print()


def test_mac_tampering():
    print("=== 3. Перевірка MAC (зміна байта та чужий ключ) ===")
    os.makedirs(TEST_DIR, exist_ok=True)

    orig_path = os.path.join(TEST_DIR, "mac_target.txt")
    tampered_path = os.path.join(TEST_DIR, "mac_tampered.txt")
    raw = "Важливе повідомлення для перевірки цілісності.".encode("utf-8")

    with open(orig_path, "wb") as f:
        f.write(raw)

    # Обчислення MAC
    code, tag, err = run_cli("mac", KEY_MAC, orig_path)
    assert code == 0 and len(tag) == 16, f"Помилка mac: {err}"
    print(f"Оригінальний файл, MAC = {tag}")

    # Валідна перевірка
    code_ok, out_ok, _ = run_cli("verify", KEY_MAC, orig_path, tag)
    assert code_ok == 0 and out_ok == "OK"
    print(f"Перевірка оригіналу:        {out_ok} (exit={code_ok})")

    # Зміна 1 байта у файлі
    tampered = bytearray(raw)
    tampered[0] ^= 0x01
    with open(tampered_path, "wb") as f:
        f.write(tampered)

    code_mod, out_mod, _ = run_cli("verify", KEY_MAC, tampered_path, tag)
    assert code_mod == 1 and out_mod == "FAIL"
    print(f"Зміна 1 байта файлу:        {out_mod} (exit={code_mod})")

    # Перевірка чужим ключем
    code_key, out_key, _ = run_cli("verify", KEY_OTHER, orig_path, tag)
    assert code_key == 1 and out_key == "FAIL"
    print(f"Перевірка чужим ключем:     {out_key} (exit={code_key})\n")


def test_encrypt_then_mac():
    print("=== 4. Сценарій Encrypt-then-MAC (два різні ключі) ===")
    os.makedirs(TEST_DIR, exist_ok=True)

    plain_path = os.path.join(TEST_DIR, "secret.txt")
    cipher_path = os.path.join(TEST_DIR, "secret.enc")
    tampered_cipher = os.path.join(TEST_DIR, "secret_bad.enc")
    dec_path = os.path.join(TEST_DIR, "secret_out.txt")

    with open(plain_path, "wb") as f:
        f.write("Секретний документ: переказ 15000 грн на рахунок UA123456.".encode("utf-8"))

    # Відправник: 1) шифрує KEY_ENC; 2) обчислює MAC шифротексту ключем KEY_MAC
    c1, _, _ = run_cli("enc", KEY_ENC, plain_path, cipher_path)
    assert c1 == 0
    c2, tag, _ = run_cli("mac", KEY_MAC, cipher_path)
    assert c2 == 0
    print(f"Відправник: зашифровано ключем {KEY_ENC}, MAC шифротексту ({KEY_MAC}) = {tag}")

    # Одержувач (валідний пакет): спершу verify, потім dec
    c3, out_v, _ = run_cli("verify", KEY_MAC, cipher_path, tag)
    assert c3 == 0 and out_v == "OK"
    c4, _, _ = run_cli("dec", KEY_ENC, cipher_path, dec_path)
    assert c4 == 0
    assert sha256_file(plain_path) == sha256_file(dec_path)
    print(f"Одержувач (оригінал):       verify={out_v} (exit={c3}) -> розшифровано, SHA-256 збігається")

    # Атака: зловмисник змінює 1 байт у шифротексті (включно з IV)
    with open(cipher_path, "rb") as f:
        ct_bytes = bytearray(f.read())
    ct_bytes[-1] ^= 0xFF
    with open(tampered_cipher, "wb") as f:
        f.write(ct_bytes)

    c5, out_bad, _ = run_cli("verify", KEY_MAC, tampered_cipher, tag)
    assert c5 == 1 and out_bad == "FAIL"
    print(f"Одержувач (підміна байта):  verify={out_bad} (exit={c5}) -> розшифрування скасовано!\n")


if __name__ == "__main__":
    test_vectors()
    test_roundtrip_files()
    test_mac_tampering()
    test_encrypt_then_mac()
    print("Усі обов'язкові тести пройдено успішно.")