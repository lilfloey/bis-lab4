import getpass
import sys
from des_core import encrypt_block
from key_utils import parse_and_validate_key
from modes import cbc_decrypt, cbc_encrypt, cbc_mac, verify_mac


def read_file(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        raise FileNotFoundError(f"Вхідний файл не знайдено: '{path}'.")


def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)


def clean_path(raw_path):
    """Прибирає зайві пробіли й лапки (наприклад, після перетягування файлу в термінал)."""
    return raw_path.strip().strip("'\"")


def cmd_enc(key_hex, in_path, out_path):
    key_bytes = parse_and_validate_key(key_hex)
    data = read_file(in_path)
    encrypted = cbc_encrypt(data, key_bytes)
    write_file(out_path, encrypted)


def cmd_dec(key_hex, in_path, out_path):
    key_bytes = parse_and_validate_key(key_hex)
    data = read_file(in_path)
    decrypted = cbc_decrypt(data, key_bytes)
    write_file(out_path, decrypted)


def cmd_mac(key_hex, in_path):
    key_bytes = parse_and_validate_key(key_hex)
    data = read_file(in_path)
    tag = cbc_mac(data, key_bytes)
    print(tag.hex().upper())


def cmd_verify(key_hex, in_path, tag_hex):
    key_bytes = parse_and_validate_key(key_hex)
    data = read_file(in_path)
    if verify_mac(data, key_bytes, tag_hex):
        print("OK")
        return 0
    print("FAIL")
    return 1


def cmd_block(key_hex, block_hex):
    """Шифрує один 8-байтовий hex-блок із друком 16 раундів (для тестових векторів)."""
    key_bytes = parse_and_validate_key(key_hex)
    cleaned_block = block_hex.strip()
    if len(cleaned_block) != 16:
        raise ValueError("Блок має містити рівно 16 hex-символів (8 байтів).")
    try:
        block_bytes = bytes.fromhex(cleaned_block)
    except ValueError:
        raise ValueError("Блок містить недопустимі hex-символи.")
    encrypt_block(block_bytes, key_bytes, show_steps=True)


def run_interactive():
    print("\n=== Інтерактивний режим DES (CBC / CBC-MAC) ===")
    print("1 - Зашифрувати файл (enc)")
    print("2 - Розшифрувати файл (dec)")
    print("3 - Обчислити MAC файлу (mac)")
    print("4 - Перевірити MAC файлу (verify)")
    choice = input("Оберіть режим (1-4): ").strip()

    if choice not in ("1", "2", "3", "4"):
        print("Невірний вибір режиму.", file=sys.stderr)
        return 1

    # Введення ключа без відображення символів у терміналі
    key_hex = getpass.getpass("Введіть ключ (16 hex-символів): ").strip()

    try:
        if choice == "1":
            in_path = clean_path(input("Вхідний файл: "))
            out_path = clean_path(input("Вихідний файл: "))
            cmd_enc(key_hex, in_path, out_path)
            print(f"Файл зашифровано у '{out_path}'.")
            return 0

        if choice == "2":
            in_path = clean_path(input("Зашифрований файл: "))
            out_path = clean_path(input("Вихідний файл: "))
            cmd_dec(key_hex, in_path, out_path)
            print(f"Файл розшифровано у '{out_path}'.")
            return 0

        if choice == "3":
            in_path = clean_path(input("Вхідний файл: "))
            cmd_mac(key_hex, in_path)
            return 0

        if choice == "4":
            in_path = clean_path(input("Вхідний файл: "))
            tag_hex = input("Очікуваний MAC (16 hex-символів): ").strip()
            return cmd_verify(key_hex, in_path, tag_hex)

    except (ValueError, OSError) as err:
        print(f"Помилка: {err}", file=sys.stderr)
        return 1


def print_usage():
    print(
        "Використання:\n"
        "  sh run.sh enc    KEYHEX вхідний_файл вихідний_файл\n"
        "  sh run.sh dec    KEYHEX вхідний_файл вихідний_файл\n"
        "  sh run.sh mac    KEYHEX вхідний_файл\n"
        "  sh run.sh verify KEYHEX вхідний_файл TAGHEX\n"
        "  sh run.sh block  KEYHEX BLOCKHEX\n"
        "  sh run.sh interactive",
        file=sys.stderr,
    )


def main():
    args = sys.argv[1:]

    if not args or args[0] == "interactive":
        sys.exit(run_interactive())

    mode = args[0].lower()

    try:
        if mode == "enc" and len(args) == 4:
            cmd_enc(args[1], args[2], args[3])
            sys.exit(0)

        if mode == "dec" and len(args) == 4:
            cmd_dec(args[1], args[2], args[3])
            sys.exit(0)

        if mode == "mac" and len(args) == 3:
            cmd_mac(args[1], args[2])
            sys.exit(0)

        if mode == "verify" and len(args) == 4:
            code = cmd_verify(args[1], args[2], args[3])
            sys.exit(code)

        if mode == "block" and len(args) == 3:
            cmd_block(args[1], args[2])
            sys.exit(0)

        print("Помилка: невідома команда або невірна кількість аргументів.", file=sys.stderr)
        print_usage()
        sys.exit(1)

    except (ValueError, OSError) as err:
        print(f"Помилка: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()