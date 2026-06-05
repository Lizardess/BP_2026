import socket
import base64
import time

UDP_IP = "127.0.0.1"
UDP_PORT = 40868

# ===== Nastavenia =====
EXPECTED_MESSAGE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ABC"
EXPECTED_BASE64_MESSAGE = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODlBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWmFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OUFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5QUJD"
EXPECTED_PAYLOAD_LENGTH = len(EXPECTED_BASE64_MESSAGE)
EXPECTED_BASE64_BYTES = EXPECTED_BASE64_MESSAGE.encode("ascii")


FRAME_HEADER_SIZE = 3

SEND_INTERVAL = 4
TEST_DURATION = 240
SOCKET_TIMEOUT = 0.5

# ===== Socket =====
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((UDP_IP, UDP_PORT))
sock.settimeout(SOCKET_TIMEOUT)

print(f"Listening on udp://{UDP_IP}:{UDP_PORT}")
print("Test sa spustí pri prijatí prvého paketu...")

# ===== Štatistika =====
test_started = False
start_time = None
end_time = None

received_total = 0
correct_total = 0
wrong_total = 0
decode_error_total = 0

wrong_packet_numbers = []
decode_error_packet_numbers = []

# ===== Hamming štatistika =====
hamming_all = []
hamming_wrong_only = []
max_hamming = 0

# ===== Bitový Hamming / BER štatistika =====
bit_hamming_all = []
bit_hamming_wrong_only = []
max_bit_hamming = 0
total_bit_errors = 0
total_compared_bits = 0

# ===== Zoskupovanie chýb =====
error_groups = {}


def extract_message_part(data: bytes, expected_payload_len: int) -> bytes:
    if len(data) < expected_payload_len:
        raise ValueError(
            f"Paket je kratší ako očakávaný payload. "
            f"Dĺžka paketu={len(data)}, očakávaný payload={expected_payload_len}"
        )

    return data[-expected_payload_len:]


def check_header_position(data: bytes, expected_payload_len: int, frame_header_size: int):
    expected_header_index = len(data) - expected_payload_len - frame_header_size
    expected_header_from_end = expected_payload_len + frame_header_size

    header_info = {
        "ok": False,
        "expected_header_index": expected_header_index,
        "expected_header_from_end": expected_header_from_end,
        "header_byte_at_expected_index": None,
        "expected_length_byte": expected_payload_len if 0 <= expected_payload_len <= 255 else None,
        "found_positions": [],
        "reason": ""
    }

    if expected_payload_len > 255:
        header_info["reason"] = "Očakávaná dĺžka payloadu je väčšia ako 255, nedá sa reprezentovať jedným length bajtom."
        return header_info

    expected_length_byte = expected_payload_len

    header_info["found_positions"] = [
        i for i, b in enumerate(data)
        if b == expected_length_byte
    ]

    if expected_header_index < 0:
        header_info["reason"] = "Paket je príliš krátky na to, aby obsahoval hlavičku aj payload."
        return header_info

    if expected_header_index >= len(data):
        header_info["reason"] = "Očakávaná pozícia hlavičky je mimo paketu."
        return header_info

    header_byte = data[expected_header_index]
    header_info["header_byte_at_expected_index"] = header_byte

    if header_byte == expected_length_byte:
        header_info["ok"] = True
        header_info["reason"] = "Hlavička je na očakávanom mieste."
    else:
        header_info["ok"] = False
        header_info["reason"] = "Na očakávanej pozícii nie je správny length bajt."

    return header_info


def practical_hamming_distance(expected: bytes, received: bytes) -> int:
    min_len = min(len(expected), len(received))
    diff = sum(1 for i in range(min_len) if expected[i] != received[i])
    diff += abs(len(expected) - len(received))
    return diff


def bit_hamming_distance(expected: bytes, received: bytes):
    min_len = min(len(expected), len(received))
    max_len = max(len(expected), len(received))

    bit_errors = 0
    compared_bits = max_len * 8

    for i in range(min_len):
        xor_val = expected[i] ^ received[i]
        bit_errors += xor_val.bit_count()

    bit_errors += abs(len(expected) - len(received)) * 8

    return bit_errors, compared_bits


def add_error_group(group_type: str, key: str, packet_number: int, hamming: int):
    group_key = (group_type, key)

    if group_key not in error_groups:
        error_groups[group_key] = {
            "type": group_type,
            "value": key,
            "count": 0,
            "packet_numbers": [],
            "hamming_values": []
        }

    error_groups[group_key]["count"] += 1
    error_groups[group_key]["packet_numbers"].append(packet_number)
    error_groups[group_key]["hamming_values"].append(hamming)


def get_diff_positions(expected: bytes, received: bytes):
    return [
        i for i, (a, b) in enumerate(zip(expected, received))
        if a != b
    ]


def print_header_check(header_info):
    print(f"Header check: {'OK' if header_info['ok'] else 'FAIL'}")
    print(f"Header reason: {header_info['reason']}")
    print(f"Expected header index: {header_info['expected_header_index']}")
    print(f"Expected header position from end: {header_info['expected_header_from_end']} bytes")
    print(f"Expected length byte: {header_info['expected_length_byte']}")

    header_byte = header_info["header_byte_at_expected_index"]
    if header_byte is None:
        print("Header byte at expected index: N/A")
    else:
        print(f"Header byte at expected index: 0x{header_byte:02x} ({header_byte})")

    print(f"All matching length-byte positions: {header_info['found_positions']}")


print("\n===== Čakám na prvý paket =====")

while True:
    if test_started and time.time() >= end_time:
        break

    try:
        data, addr = sock.recvfrom(8192)
    except socket.timeout:
        continue

    if not data:
        continue

    if not test_started:
        test_started = True
        start_time = time.time()
        end_time = start_time + TEST_DURATION
        print("\n===== Test spustený =====")
        print(f"Prvý paket prišiel z: {addr}")
        print(f"Dĺžka testu: {TEST_DURATION} s")
        print(f"Test skončí o {TEST_DURATION} sekúnd od prvého prijatého paketu.\n")

    if time.time() > end_time:
        break

    received_total += 1
    current_packet_number = received_total

    packet_hamming = None
    packet_bit_hamming = None
    packet_compared_bits = None
    payload_before_decode = None
    message_part = None
    header_info = check_header_position(data, EXPECTED_PAYLOAD_LENGTH, FRAME_HEADER_SIZE)

    try:
        # Payload je posledných EXPECTED_PAYLOAD_LENGTH bajtov paketu
        message_part = extract_message_part(data, EXPECTED_PAYLOAD_LENGTH)

        # Hamming a BER sa počítajú priamo z bajtov pred UTF-8/Base64 dekódovaním
        diff_positions = get_diff_positions(EXPECTED_BASE64_BYTES, message_part)
        diff_count_common = len(diff_positions)
        length_difference = abs(len(EXPECTED_BASE64_BYTES) - len(message_part))

        packet_hamming = practical_hamming_distance(EXPECTED_BASE64_BYTES, message_part)
        packet_bit_hamming, packet_compared_bits = bit_hamming_distance(
            EXPECTED_BASE64_BYTES, message_part
        )

        if packet_hamming > max_hamming:
            max_hamming = packet_hamming
        if packet_bit_hamming > max_bit_hamming:
            max_bit_hamming = packet_bit_hamming

        payload_before_decode = message_part.decode("latin1")

        # Base64 decode
        decoded_bytes = base64.b64decode(message_part, validate=True)
        decoded_message = decoded_bytes.decode("utf-8", errors="strict")

        # Započítanie metrík
        hamming_all.append(packet_hamming)
        bit_hamming_all.append(packet_bit_hamming)
        total_bit_errors += packet_bit_hamming
        total_compared_bits += packet_compared_bits

        print(f"Packet #{current_packet_number}")
        print(f"RAW: {data.hex()}")
        print_header_check(header_info)
        print(f"Message part before Base64 decode: {payload_before_decode}")
        print(f"Message length: {len(message_part)}")
        print(f"Expected length: {len(EXPECTED_BASE64_BYTES)}")
        print(f"Message repr: {repr(payload_before_decode)}")
        print(f"Diff positions: {diff_positions}")
        print(f"Diff count in common part: {diff_count_common}")
        print(f"Length difference: {length_difference}")
        print(f"Message part after Base64 decode: {decoded_message}")
        print(f"Hamming distance: {packet_hamming}")
        print(f"Bit Hamming distance: {packet_bit_hamming}")
        print("-" * 50)

        if message_part == EXPECTED_BASE64_BYTES:
            correct_total += 1
        else:
            wrong_total += 1
            wrong_packet_numbers.append(current_packet_number)
            hamming_wrong_only.append(packet_hamming)
            bit_hamming_wrong_only.append(packet_bit_hamming)
            add_error_group("wrong_message", payload_before_decode, current_packet_number, packet_hamming)

    except Exception as e:
        decode_error_total += 1
        wrong_total += 1
        wrong_packet_numbers.append(current_packet_number)
        decode_error_packet_numbers.append(current_packet_number)

        if message_part is not None:
            if packet_hamming is None or packet_bit_hamming is None or packet_compared_bits is None:
                diff_positions = get_diff_positions(EXPECTED_BASE64_BYTES, message_part)
                diff_count_common = len(diff_positions)
                length_difference = abs(len(EXPECTED_BASE64_BYTES) - len(message_part))

                packet_hamming = practical_hamming_distance(EXPECTED_BASE64_BYTES, message_part)
                packet_bit_hamming, packet_compared_bits = bit_hamming_distance(
                    EXPECTED_BASE64_BYTES, message_part
                )
            else:
                diff_positions = get_diff_positions(EXPECTED_BASE64_BYTES, message_part)
                diff_count_common = len(diff_positions)
                length_difference = abs(len(EXPECTED_BASE64_BYTES) - len(message_part))

            if payload_before_decode is None:
                payload_before_decode = message_part.decode("latin1")

        else:
            diff_positions = []
            diff_count_common = 0
            length_difference = len(EXPECTED_BASE64_BYTES)

            packet_hamming = len(EXPECTED_BASE64_BYTES)
            packet_bit_hamming = len(EXPECTED_BASE64_BYTES) * 8
            packet_compared_bits = len(EXPECTED_BASE64_BYTES) * 8

        if packet_hamming > max_hamming:
            max_hamming = packet_hamming
        if packet_bit_hamming > max_bit_hamming:
            max_bit_hamming = packet_bit_hamming

        hamming_all.append(packet_hamming)
        hamming_wrong_only.append(packet_hamming)
        bit_hamming_all.append(packet_bit_hamming)
        bit_hamming_wrong_only.append(packet_bit_hamming)
        total_bit_errors += packet_bit_hamming
        total_compared_bits += packet_compared_bits

        print(f"Packet #{current_packet_number}")
        print(f"RAW: {data.hex()}")
        print_header_check(header_info)

        if payload_before_decode is not None:
            print(f"Message part before Base64 decode: {payload_before_decode}")
            print(f"Message length: {len(message_part)}")
            print(f"Expected length: {len(EXPECTED_BASE64_BYTES)}")
            print(f"Message repr: {repr(payload_before_decode)}")
            print(f"Diff positions: {diff_positions}")
            print(f"Diff count in common part: {diff_count_common}")
            print(f"Length difference: {length_difference}")

        print(f"Chyba pri spracovaní: {e}")
        print(f"Hamming distance: {packet_hamming}")
        print(f"Bit Hamming distance: {packet_bit_hamming}")
        print("-" * 50)

        if payload_before_decode is not None:
            add_error_group("decode_error_with_message", payload_before_decode, current_packet_number, packet_hamming)
        else:
            add_error_group("decode_error_exception", str(e), current_packet_number, packet_hamming)

# ===== Výpočet štatistiky =====
if not test_started:
    print("\nPočas behu skriptu neprišla žiadna správa.")
else:
    expected_packets = round(TEST_DURATION / SEND_INTERVAL)
    packet_loss_count = max(expected_packets - received_total, 0)

    if expected_packets > 0:
        packet_loss_percent = (packet_loss_count / expected_packets) * 100
    else:
        packet_loss_percent = 0.0

    if received_total > 0:
        success_rate = (correct_total / received_total) * 100
        wrong_rate = (wrong_total / received_total) * 100
        avg_hamming_all = sum(hamming_all) / len(hamming_all) if hamming_all else 0.0
        avg_hamming_percent = (
            (avg_hamming_all / len(EXPECTED_BASE64_MESSAGE)) * 100
            if len(EXPECTED_BASE64_MESSAGE) > 0 else 0.0
        )
        avg_bit_hamming_all = sum(bit_hamming_all) / len(bit_hamming_all) if bit_hamming_all else 0.0
    else:
        success_rate = 0.0
        wrong_rate = 0.0
        avg_hamming_all = 0.0
        avg_hamming_percent = 0.0
        avg_bit_hamming_all = 0.0

    if hamming_wrong_only:
        avg_hamming_wrong_only = sum(hamming_wrong_only) / len(hamming_wrong_only)
    else:
        avg_hamming_wrong_only = 0.0

    if bit_hamming_wrong_only:
        avg_bit_hamming_wrong_only = sum(bit_hamming_wrong_only) / len(bit_hamming_wrong_only)
    else:
        avg_bit_hamming_wrong_only = 0.0

    if total_compared_bits > 0:
        ber = total_bit_errors / total_compared_bits
    else:
        ber = 0.0

    print("\n" + "=" * 60)
    print("ŠTATISTIKA PRENOSU")
    print("=" * 60)
    print(f"Očakávaná správa:            {EXPECTED_MESSAGE}")
    print(f"Očakávaná Base64 správa:     {EXPECTED_BASE64_MESSAGE}")
    print(f"Perióda vysielania:          {SEND_INTERVAL} s")
    print(f"Dĺžka testu:                 {TEST_DURATION} s")
    print(f"Očakávaný počet paketov:     {expected_packets}")
    print(f"Prijatých paketov:           {received_total}")
    print(f"Správnych paketov:           {correct_total}")
    print(f"Chybných paketov:            {wrong_total}")
    print(f"Z toho decode chýb:          {decode_error_total}")
    print(f"Stratených paketov:          {packet_loss_count}")
    print(f"Packet loss:                 {packet_loss_percent:.2f} %")
    print(f"Success rate:                {success_rate:.2f} %")
    print(f"Wrong packet rate:           {wrong_rate:.2f} %")
    print("-" * 60)
    print(f"Avg Hamming [all]:           {avg_hamming_all:.2f}")
    print(f"Avg Hamming [wrong only]:    {avg_hamming_wrong_only:.2f}")
    print(f"Avg Hamming [%]:             {avg_hamming_percent:.2f} %")
    print(f"Max Hamming:                 {max_hamming}")
    print(f"Avg Bit Hamming [all]:       {avg_bit_hamming_all:.2f}")
    print(f"Avg Bit Hamming [wrong only]: {avg_bit_hamming_wrong_only:.2f}")
    print(f"Max Bit Hamming:             {max_bit_hamming}")
    print(f"Total bit errors:            {total_bit_errors}")
    print(f"Total compared bits:         {total_compared_bits}")
    print(f"BER:                         {ber:.6f}")
    print("=" * 60)

    if wrong_packet_numbers:
        print("\nChybné pakety:")
        print(", ".join(map(str, wrong_packet_numbers)))

    if decode_error_packet_numbers:
        print("\nPakety s chybou pri spracovaní:")
        print(", ".join(map(str, decode_error_packet_numbers)))

    if error_groups:
        print("\nZOSKUPENÉ CHYBY:")
        print("=" * 60)

        sorted_groups = sorted(
            error_groups.values(),
            key=lambda x: x["count"],
            reverse=True
        )

        for i, group in enumerate(sorted_groups, 1):
            avg_group_hamming = sum(group["hamming_values"]) / len(group["hamming_values"])

            print(f"\nChyba #{i}")
            print(f"Typ: {group['type']}")
            print(f"Počet výskytov: {group['count']}")
            print(f"Pakety: {', '.join(map(str, group['packet_numbers']))}")
            print(f"Priemerný Hamming v tejto skupine: {avg_group_hamming:.2f}")
            print(f"Hodnota chyby: {group['value']}")
            print("-" * 60)