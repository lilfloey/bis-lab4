import time

from des_core import encrypt_block
from key_utils import WEAK_KEYS_HEX
from modes import BLOCK_SIZE, cbc_decrypt, cbc_encrypt


def bit_diff(a, b):
    """Повертає кількість бітів, якими відрізняються два однакові за довжиною масиви байтів."""
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def invert_bytes(data):
    """Побітове заперечення (NOT) для послідовності байтів."""
    return bytes(b ^ 0xFF for b in data)


def format_duration(seconds):
    """Форматує великі проміжки часу у зручні одиниці."""
    if seconds < 60:
        return f"{seconds:.1f} с"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} хв"
    hours = minutes / 60
    if hours < 48:
        return f"{hours:.1f} год"
    days = hours / 24
    if days < 365 * 2:
        return f"{days:.1f} днів"
    years = days / 365.25
    if years < 1e6:
        return f"{years:,.1f} років"
    return f"{years:.2e} років"


def experiment_cbc_error_propagation():
    print("=" * 72)
    print("ДОСЛІДЖЕННЯ 1. Поширення помилки в режимі CBC")
    print("=" * 72)

    key = bytes.fromhex("0123456789ABCDEF")
    iv = bytes.fromhex("1234567890ABCDEF")
    plaintext = b"Block_1_Block_2_Block_3_Block_4_"  # рівно 4 блоки по 8 байтів

    # Шифруємо (на виході: IV + C1 + C2 + C3 + C4 + C5_padding)
    encrypted = cbc_encrypt(plaintext, key, iv=iv)

    # Інвертуємо рівно 1 біт (старший біт першого байта блоку C2 -> зміщення 8 (IV) + 8 (C1) = 16)
    corrupted = bytearray(encrypted)
    corrupted[16] ^= 0x80

    decrypted = cbc_decrypt(bytes(corrupted), key)

    print("Інвертовано 1 біт у шифротексті: блок C2, байт 0, маска 0x80 (старший біт).")
    print("-" * 72)
    print(f"{'Блок':<6} {'Оригінал (hex)':<18} {'Після dec (hex)':<18} {'Змінено бітів'}")
    print("-" * 72)

    for i in range(0, len(plaintext), BLOCK_SIZE):
        orig_blk = plaintext[i:i + BLOCK_SIZE]
        dec_blk = decrypted[i:i + BLOCK_SIZE]
        diff = bit_diff(orig_blk, dec_blk)
        blk_num = i // BLOCK_SIZE + 1
        print(
            f"P{blk_num:<5} {orig_blk.hex().upper():<18} "
            f"{dec_blk.hex().upper():<18} {diff} / 64"
        )

    print("-" * 72)
    print(
        "Висновок: блок P2 повністю спотворено (лавинний ефект у D_K(C2')), "
        "у блоці P3 змінено рівно 1 біт на тій самій позиції (через XOR із C2'), "
        "а блоки P1 та P4 відновилися без помилок (самосинхронізація CBC).\n"
    )


def experiment_key_properties():
    print("=" * 72)
    print("ДОСЛІДЖЕННЯ 2. Властивості ключа DES")
    print("=" * 72)

    pt = bytes.fromhex("0123456789ABCDEF")
    key = bytes.fromhex("133457799BBCDFF1")

    # 2.1. Ігнорування бітів парності
    key_flipped_parity = bytes(b ^ 0x01 for b in key)  # інвертуємо молодший біт кожного байта
    ct1 = encrypt_block(pt, key)
    ct2 = encrypt_block(pt, key_flipped_parity)
    print("2.1. Біти парності:")
    print(f"  K1 = {key.hex().upper()} -> E(K1, P) = {ct1.hex().upper()}")
    print(f"  K2 = {key_flipped_parity.hex().upper()} -> E(K2, P) = {ct2.hex().upper()}")
    print(f"  Результати однакові: {ct1 == ct2}\n")

    # 2.2. Слабкі ключі: E(K, E(K, P)) == P
    print("2.2. Повторне шифрування слабкими ключами (інволютивність):")
    for wk_hex in sorted(WEAK_KEYS_HEX):
        wk = bytes.fromhex(wk_hex)
        once = encrypt_block(pt, wk)
        twice = encrypt_block(once, wk)
        print(f"  K = {wk_hex} | E(K,P) = {once.hex().upper()} | E(K,E(K,P)) == P: {twice == pt}")
    print()

    # 2.3. Властивість доповнення: E(~K, ~P) == ~E(K, P)
    not_k = invert_bytes(key)
    not_p = invert_bytes(pt)
    lhs = encrypt_block(not_p, not_k)
    rhs = invert_bytes(encrypt_block(pt, key))
    print("2.3. Властивість доповнення E(~K, ~P) = ~E(K, P):")
    print(f"  E(~K, ~P) = {lhs.hex().upper()}")
    print(f"  ~E(K, P)  = {rhs.hex().upper()}")
    print(f"  Рівність виконується: {lhs == rhs}\n")

    # 2.4. Оцінка часу повного перебору 2^56 ключів
    print("2.4. Оцінка часу повного перебору 2^56 ключів:")
    iterations = 3000
    t0 = time.perf_counter()
    for i in range(iterations):
        cand_key = i.to_bytes(8, byteorder="big")
        encrypt_block(pt, cand_key)
    elapsed = time.perf_counter() - t0

    speed_local = iterations / elapsed
    total_keys = 2 ** 56
    avg_keys = 2 ** 55

    print(f"  Локальний замір (Python, 1 потік): {iterations} ключів за {elapsed:.3f} с")
    print(f"  Швидкість реалізації:              ~{speed_local:,.0f} ключів/с\n")

    benchmarks = [
        ("Цей комп'ютер (власний Python, 1 потік)", speed_local),
        ("Оптимізований C/bitsliced CPU (~10^8 ключів/с)", 1e8),
        ("EFF Deep Crack (1998, ASIC, ~9*10^10 ключів/с)", 9e10),
        ("COPACOBANA (2006, 120 FPGA, ~6.5*10^10 ключів/с)", 6.5e10),
        ("Сучасний FPGA-кластер (напр. crack.sh, ~10^12 ключів/с)", 1e12),
    ]

    print(f"{'Платформа':<56} {'Повний (2^56)':<18} {'Середній (2^55)'}")
    print("-" * 92)
    for name, rate in benchmarks:
        full_t = format_duration(total_keys / rate)
        avg_t = format_duration(avg_keys / rate)
        print(f"{name:<56} {full_t:<18} {avg_t}")
    print()


if __name__ == "__main__":
    experiment_cbc_error_propagation()
    experiment_key_properties()