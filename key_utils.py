import sys

# 4 слабкі ключі DES (стандартний запис із непарною парністю)
WEAK_KEYS_HEX = {
    "0101010101010101",
    "FEFEFEFEFEFEFEFE",
    "1F1F1F1F0E0E0E0E",
    "E0E0E0E0F1F1F1F1",
}

# 12 напівслабких ключів DES (6 пар)
SEMI_WEAK_KEYS_HEX = {
    "01FE01FE01FE01FE", "FE01FE01FE01FE01",
    "1FE01FE00EF10EF1", "E01FE01FF10EF10E",
    "01E001E001F101F1", "E001E001F101F101",
    "1FFE1FFE0EFE0EFE", "FE1FFE1FFE0EFE0E",
    "011F011F010E010E", "1F011F010E010E01",
    "E0FEE0FEF1FEF1FE", "FEE0FEE0FEF1FEF1",
}


def strip_parity(key_bytes):
    """Обнуляє молодший біт (біт парності) у кожному байті ключа."""
    return bytes(b & 0xFE for b in key_bytes)


# Зберігаємо масковані версії, щоб відхиляти слабкі ключі незалежно від бітів парності
WEAK_KEYS_MASKED = {strip_parity(bytes.fromhex(k)) for k in WEAK_KEYS_HEX}
SEMI_WEAK_KEYS_MASKED = {strip_parity(bytes.fromhex(k)) for k in SEMI_WEAK_KEYS_HEX}


def find_parity_errors(key_bytes):
    """Повертає список номерів байтів (1..8), де порушено непарну парність."""
    bad_bytes = []
    for idx, byte in enumerate(key_bytes, start=1):
        # Кількість одиничних бітів у байті має бути непарною
        if bin(byte).count("1") % 2 == 0:
            bad_bytes.append(idx)
    return bad_bytes


def is_weak_key(key_bytes):
    return strip_parity(key_bytes) in WEAK_KEYS_MASKED


def is_semi_weak_key(key_bytes):
    return strip_parity(key_bytes) in SEMI_WEAK_KEYS_MASKED


def parse_and_validate_key(key_hex, allow_weak=False, warn_parity=True):
    """Перевіряє hex-ключ і повертає 8 байтів або кидає ValueError."""
    cleaned = key_hex.strip()
    if len(cleaned) != 16:
        raise ValueError(f"Ключ має містити рівно 16 hex-символів (отримано {len(cleaned)}).")

    try:
        key_bytes = bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError("Ключ містить недопустимі символи (дозволено лише 0-9, A-F).")

    if not allow_weak:
        if is_weak_key(key_bytes):
            raise ValueError("Ключ відхилено: це слабкий ключ DES.")
        if is_semi_weak_key(key_bytes):
            raise ValueError("Ключ відхилено: це напівслабкий ключ DES.")

    bad_parity = find_parity_errors(key_bytes)
    if bad_parity and warn_parity:
        positions = ", ".join(str(i) for i in bad_parity)
        print(
            f"Попередження: порушено непарну парність у байтах: {positions}.",
            file=sys.stderr,
        )

    return key_bytes


if __name__ == "__main__":
    # 1. Валідні ключі з тестових векторів
    k1 = parse_and_validate_key("133457799BBCDFF1")
    k2 = parse_and_validate_key("0123456789ABCDEF")
    print("Тестові ключі валідні:", k1.hex().upper(), k2.hex().upper())

    # 2. Перевірка порушення парності (змінено молодший біт першого байта: 13 -> 12)
    print("\nПеревірка порушення парності (очікується попередження):")
    parse_and_validate_key("123457799BBCDFF1")

    # 3. Перевірка відхилення слабкого ключа (у тому числі зі зміненою парністю)
    for bad_key in ("0101010101010101", "0000000000000000", "01FE01FE01FE01FE"):
        try:
            parse_and_validate_key(bad_key)
            raise AssertionError(f"Ключ {bad_key} мав бути відхилений!")
        except ValueError as err:
            print(f"Ключ {bad_key} -> OK ({err})")

    # 4. Перевірка некоректної довжини
    try:
        parse_and_validate_key("1234ABCD")
        raise AssertionError("Короткий ключ мав бути відхилений!")
    except ValueError as err:
        print(f"Короткий ключ -> OK ({err})")