import hmac
import os
from des_core import des_block, generate_subkeys

BLOCK_SIZE = 8


def xor_bytes(a, b):
    """Побайтове виключне АБО (XOR) для двох блоків однакової довжини."""
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data):
    """Доповнює байти за стандартом PKCS#7 до кратності 8 байтам."""
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data):
    """Знімає та перевіряє доповнення PKCS#7."""
    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError("Некоректна довжина розшифрованих даних.")

    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Некоректне доповнення PKCS#7 (невірний ключ або пошкоджений файл).")

    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Некоректне доповнення PKCS#7 (невірний ключ або пошкоджений файл).")

    return data[:-pad_len]


def cbc_encrypt(data, key_bytes, iv=None, show_steps=False):
    """Шифрує байти в режимі CBC з PKCS#7. Повертає IV || шифротекст."""
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    elif len(iv) != BLOCK_SIZE:
        raise ValueError("Вектор ініціалізації (IV) повинен мати довжину рівно 8 байтів.")

    subkeys = generate_subkeys(key_bytes)
    padded = pkcs7_pad(data)

    out = bytearray(iv)
    prev = iv

    if show_steps:
        print(f"IV: {iv.hex().upper()}")
        print("-" * 68)
        print(f"{'Блок':<6} {'P_i':<18} {'P_i XOR C_(i-1)':<18} {'C_i':<18}")
        print("-" * 68)

    for idx in range(0, len(padded), BLOCK_SIZE):
        block = padded[idx:idx + BLOCK_SIZE]
        xored = xor_bytes(block, prev)
        cipher_block = des_block(xored, subkeys, decrypt=False)
        out.extend(cipher_block)

        if show_steps:
            block_num = idx // BLOCK_SIZE + 1
            print(f"{block_num:<6} {block.hex().upper():<18} {xored.hex().upper():<18} {cipher_block.hex().upper():<18}")

        prev = cipher_block

    if show_steps:
        print("-" * 68 + "\n")

    return bytes(out)


def cbc_decrypt(data, key_bytes):
    """Розшифровує IV || шифротекст у режимі CBC і знімає доповнення PKCS#7."""
    if len(data) < 2 * BLOCK_SIZE or len(data) % BLOCK_SIZE != 0:
        raise ValueError("Некоректний розмір зашифрованих даних для DES-CBC.")

    iv = data[:BLOCK_SIZE]
    ciphertext = data[BLOCK_SIZE:]
    subkeys = generate_subkeys(key_bytes)

    plain = bytearray()
    prev = iv

    for idx in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[idx:idx + BLOCK_SIZE]
        decrypted = des_block(block, subkeys, decrypt=True)
        plain.extend(xor_bytes(decrypted, prev))
        prev = block

    return pkcs7_unpad(bytes(plain))


def cbc_mac(data, key_bytes):
    """Обчислює 8-байтовий CBC-MAC із нульовим IV та доповненням PKCS#7."""
    subkeys = generate_subkeys(key_bytes)
    padded = pkcs7_pad(data)

    prev = b"\x00" * BLOCK_SIZE
    for idx in range(0, len(padded), BLOCK_SIZE):
        block = padded[idx:idx + BLOCK_SIZE]
        prev = des_block(xor_bytes(block, prev), subkeys, decrypt=False)

    return prev


def verify_mac(data, key_bytes, expected_tag_hex):
    """Порівнює обчислений CBC-MAC із переданим 16-символьним hex-тегом."""
    cleaned = expected_tag_hex.strip()
    if len(cleaned) != 16:
        return False

    try:
        expected_bytes = bytes.fromhex(cleaned)
    except ValueError:
        return False

    actual_bytes = cbc_mac(data, key_bytes)
    return hmac.compare_digest(actual_bytes, expected_bytes)


if __name__ == "__main__":
    key = bytes.fromhex("0123456789ABCDEF")
    msg = b"Now is the time for all "

    # Тестовий вектор 3: ланцюжок CBC (FIPS 81)
    iv = bytes.fromhex("1234567890ABCDEF")
    expected_cbc_24 = bytes.fromhex(
        "E5C7CDDE872BF27C"
        "43E934008C389C0F"
        "683788499A7C05F6"
    )
    ct_full = cbc_encrypt(msg, key, iv=iv, show_steps=True)
    assert ct_full[:8] == iv
    assert ct_full[8:32] == expected_cbc_24, f"Помилка CBC: {ct_full[8:32].hex().upper()}"
    assert cbc_decrypt(ct_full, key) == msg
    print("Вектор 3 (CBC FIPS 81):     OK")

    # Тестовий вектор 4: MAC для "Now is the time for all "
    expected_mac = "11B27D834A55577B"
    tag = cbc_mac(msg, key).hex().upper()
    assert tag == expected_mac, f"Помилка MAC: {tag}"
    assert verify_mac(msg, key, expected_mac) is True
    assert verify_mac(msg + b"!", key, expected_mac) is False
    print(f"Вектор 4 (MAC фрази):       OK ({tag})")

    # Тестовий вектор 5: MAC порожнього файлу
    expected_empty_mac = "086F9A1D74C94D4E"
    empty_tag = cbc_mac(b"", key).hex().upper()
    assert empty_tag == expected_empty_mac, f"Помилка MAC порожнього файлу: {empty_tag}"
    print(f"Вектор 5 (MAC порожнього):  OK ({empty_tag})")