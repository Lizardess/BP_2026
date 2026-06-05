import socket, json, struct
from collections import defaultdict
from Crypto.Cipher import AES
from Crypto.Hash import CMAC

UDP_IP   = "127.0.0.1"
UDP_PORT = 40868

NWK_SKEY = "5186B09D9EFC856ADCB4B9C710FEB71E"
APP_SKEY = "C3EAA0A6D8D1B9DC5D5700274EF4F8BA"

UP_MHDR   = {0x40, 0x60}   # uplink
DOWN_MHDR = {0x80, 0xA0}   # downlink
MHDR_SET  = UP_MHDR | DOWN_MHDR

TAIL_TRIES = [4, 6, 0, 8]
DEBUG = False
UPLINKS_ONLY = True

# --- stav pre odhad FCnt32 ---
FCNT_MSB = defaultdict(lambda: 0)
LAST_FCNT16 = {}

# ---- pomocné čítanie čísiel ----
def read_i16(b): return struct.unpack(">h", b)[0]
def read_u16(b): return struct.unpack(">H", b)[0]
def read_i24(b):
    n = b[0]<<16 | b[1]<<8 | b[2]
    if n & 0x800000: n -= 1<<24
    return n

# ---- Cayenne dekódér ----
def cayenne_decode(payload: bytes):
    i, n = 0, len(payload)
    out, pretty, score = {}, [], 0
    while i + 2 <= n:
        ch  = payload[i]; i += 1
        typ = payload[i]; i += 1

        if typ == 0x00 and i+1 <= n:  # Digital Input
            v = payload[i]; i += 1
            out[f"digital_in_{ch}"] = int(v); score += 1
            pretty.append(f"digital_in_{ch}: {v}")
        elif typ == 0x01 and i+1 <= n:  # Digital Output
            v = payload[i]; i += 1
            out[f"digital_out_{ch}"] = int(v); score += 1
            pretty.append(f"digital_out_{ch}: {v}")
        elif typ == 0x02 and i+2 <= n:  # Analog Input (0.01)
            v = read_i16(payload[i:i+2])/100; i += 2
            out[f"analog_in_{ch}"] = v; score += 1
            pretty.append(f"analog_in_{ch}: {v}")
        elif typ == 0x03 and i+2 <= n:  # Analog Output (0.01)
            v = read_i16(payload[i:i+2])/100; i += 2
            out[f"analog_out_{ch}"] = v; score += 1
            pretty.append(f"analog_out_{ch}: {v}")
        elif typ == 0x65 and i+1 <= n:  # Presence
            v = payload[i]; i += 1
            out[f"presence_{ch}"] = int(v); score += 1
            pretty.append(f"presence_{ch}: {v}")
        elif typ == 0x67 and i+2 <= n:  # Temperature (0.1 °C)
            v = read_i16(payload[i:i+2])/10; i += 2
            out[f"temperature_{ch}"] = v; score += 1
            pretty.append(f"temperature_{ch}: {v} °C")
        elif typ == 0x68 and i+1 <= n:  # Relative Humidity (0.5 %)
            v = payload[i]/2; i += 1
            out[f"relative_humidity_{ch}"] = v; score += 1
            pretty.append(f"relative_humidity_{ch}: {v} %")
        elif typ == 0x73 and i+2 <= n:  # Barometer (0.1 hPa)
            v = read_u16(payload[i:i+2])/10; i += 2
            out[f"barometer_{ch}"] = v; score += 1
            pretty.append(f"barometer_{ch}: {v} hPa")
        elif typ == 0x71 and i+6 <= n:  # Accelerometer (0.001 G)
            x = read_i16(payload[i:i+2])/1000
            y = read_i16(payload[i+2:i+4])/1000
            z = read_i16(payload[i+4:i+6])/1000; i += 6
            out[f"accelerometer_{ch}"] = {"x":x, "y":y, "z":z}; score += 1
            pretty.append(f"accelerometer_{ch}: x={x}G y={y}G z={z}G")
        elif typ == 0x75 and i+2 <= n:  # Battery (mV)
            v = read_u16(payload[i:i+2]); i += 2
            out[f"battery_{ch}"] = v/1000.0; score += 1
            pretty.append(f"battery_{ch}: {v/1000.0} V")
        elif typ == 0x86 and i+9 <= n:  # GPS
            lat = read_i24(payload[i:i+3])/10000
            lon = read_i24(payload[i+3:i+6])/10000
            alt = read_i24(payload[i+6:i+9])/100; i += 9
            out[f"gps_{ch}"] = {"lat":lat, "lon":lon, "alt":alt}; score += 1
            pretty.append(f"gps_{ch}: lat={lat} lon={lon} alt={alt} m")
        else:
            break
    return score, out, pretty

# ---- LoRaWAN MIC a dešifrovanie ----
def compute_mic(nwk_skey_bytes: bytes, mhdr: int, mac_payload: bytes, direction: int, devaddr_le: bytes, fcnt32: int) -> bytes:
    msg = bytes([mhdr]) + mac_payload
    b0 = bytes([0x49, 0,0,0,0, direction]) + devaddr_le + fcnt32.to_bytes(4,"little") + bytes([0x00, len(msg)])
    cobj = CMAC.new(nwk_skey_bytes, ciphermod=AES)
    cobj.update(b0 + msg)
    return cobj.digest()[:4]

def decrypt_frm(key: bytes, devaddr_le: bytes, direction: int, fcnt32: int, frm: bytes) -> bytes:
    ks = bytearray(); i = 1
    while len(ks) < len(frm):
        ai = bytes([1,0,0,0,0,direction]) + devaddr_le + fcnt32.to_bytes(4,"little") + bytes([0,i])
        ks.extend(AES.new(key, AES.MODE_ECB).encrypt(ai)); i += 1
    return bytes(a ^ b for a,b in zip(frm, ks))

def try_decrypt_with_fcnt32(core: bytes, fcnt32_candidates, force_dir=None):
    if len(core) < 8:
        return False, {"reason": "core too short"}
    mhdr = core[0]
    m = core[1:]
    if len(m) < 7:
        return False, {"reason": "macpayload too short"}
    fctrl = m[4]
    fopts = fctrl & 0x0F
    if 7 + fopts >= len(m):
        return False, {"reason": "fopts overflow"}
    fport_i = 7 + fopts
    if fport_i >= len(m):
        return False, {"reason": "no fport possible"}

    devaddr_le = m[0:4]
    fcnt16 = int.from_bytes(m[5:7], "little")
    direction = (0 if (mhdr in UP_MHDR) else 1) if force_dir is None else force_dir

    with_mic_opts = []
    if len(m) - fport_i - 1 >= 4:
        frm_len_with_mic = len(m) - fport_i - 1 - 4
        if frm_len_with_mic >= 0:
            mac_payload_with_mic = m[:fport_i+1+frm_len_with_mic]
            recvd_mic = m[fport_i+1+frm_len_with_mic : fport_i+1+frm_len_with_mic+4]
            with_mic_opts.append((True, mac_payload_with_mic, recvd_mic))
    with_mic_opts.append((False, m, None))

    best = None
    for has_mic, mac_payload, recvd_mic in with_mic_opts:
        if len(mac_payload) < fport_i+1:
            continue
        fport = mac_payload[fport_i]
        frm = mac_payload[fport_i+1:]
        key = bytes.fromhex(APP_SKEY if fport != 0 else NWK_SKEY)
        for fcnt32 in fcnt32_candidates:
            dec = decrypt_frm(key, devaddr_le, direction, fcnt32, frm)
            score, data, pretty = cayenne_decode(dec)

            mic_ok = False
            if has_mic and recvd_mic is not None:
                try:
                    calc_mic = compute_mic(bytes.fromhex(NWK_SKEY), mhdr, mac_payload, direction, devaddr_le, fcnt32)
                    mic_ok = (calc_mic == recvd_mic)
                except Exception:
                    mic_ok = False

            final_score = score + (100 if mic_ok else 0)

            cand = {
                "mhdr": f"{mhdr:02x}",
                "devaddr_le": devaddr_le.hex(),
                "fcnt16": fcnt16,
                "fcnt": fcnt32,
                "fport": fport,
                "frm_len": len(frm),
                "dec_hex": dec.hex(),
                "score": final_score,
                "lpp_score": score,
                "data": data,
                "pretty": pretty,
                "direction": direction,
                "used_key": "AppSKey" if fport != 0 else "NwkSKey",
                "mic_checked": has_mic,
                "mic_ok": mic_ok,
            }
            if (best is None) or (cand["score"] > best["score"]):
                best = cand

    return (best is not None), best if best else {"reason":"no candidate"}

def find_best_core(raw: bytes, uplinks_only=True):
    n = len(raw)
    best = None
    for i in range(n):
        mh = raw[i]
        if mh not in MHDR_SET:
            continue
        if uplinks_only and (mh not in UP_MHDR):
            continue
        for tail in TAIL_TRIES:
            if n - tail <= i:
                continue
            core = raw[i:n-tail]
            if len(core) < 8:
                continue
            m = core[1:]
            if len(m) < 7:
                continue
            fctrl = m[4]
            fopts = fctrl & 0x0F
            fport_i = 7 + fopts
            if fport_i >= len(m):
                continue
            devaddr_le_hex = m[0:4].hex()
            fcnt16 = int.from_bytes(m[5:7], "little")
            direction = 0 if (mh in UP_MHDR) else 1
            key_state = (devaddr_le_hex, direction)
            msb = FCNT_MSB[key_state]
            candidates = [
                (msb << 16) | fcnt16,
                ((msb-1) << 16) | fcnt16 if msb > 0 else (msb << 16) | fcnt16,
                ((msb+1) << 16) | fcnt16,
            ]
            dirs = [direction] if UPLINKS_ONLY else [0,1]
            local_best = None
            for d in dirs:
                ok, info = try_decrypt_with_fcnt32(core, candidates, force_dir=d)
                if not ok:
                    continue
                if (local_best is None) or (info["score"] > local_best["score"]):
                    local_best = info
            if local_best is None:
                continue
            last = LAST_FCNT16.get(key_state)
            if last is not None and fcnt16 < last:
                FCNT_MSB[key_state] = max(FCNT_MSB[key_state], msb + 1)
            LAST_FCNT16[key_state] = fcnt16
            if DEBUG:
                print(f"[DBG] i={i} tail={tail} MHDR={local_best['mhdr']} "
                      f"DevAddr={local_best['devaddr_le']} FCnt16={local_best['fcnt16']} "
                      f"FCnt32={local_best['fcnt']} FPort={local_best['fport']} Dir={local_best['direction']} "
                      f"MIC={'OK' if local_best.get('mic_ok') else 'NO'} LPP={local_best['lpp_score']} FRM={local_best['frm_len']} score={local_best['score']}")
            if (best is None) or (local_best["score"] > best["score"]):
                best = local_best
    return best

# ---- normalizuje čísla pre JSON ----
def norm_val(x):
    if isinstance(x, float):
        if x.is_integer():
            return int(x)
        return x
    if isinstance(x, dict):
        return {k: norm_val(v) for k,v in x.items()}
    return x

# ================= Hlavný UDP loop =================
def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((UDP_IP, UDP_PORT))
    print(f"Listening on udp://{UDP_IP}:{UDP_PORT}")

    while True:
        raw, _ = sock.recvfrom(8192)
        if not raw:
            continue
        if DEBUG:
            print("[DBG] RAW:", raw.hex())

        best = find_best_core(raw, uplinks_only=UPLINKS_ONLY)
        if not best:
            print("{}")
            continue

        # Vypíše meta JSON
        meta = {
            "mhdr": best["mhdr"],
            "devaddr_le": best["devaddr_le"],
            "fcnt": best["fcnt"],
            "fport": best["fport"],
            "direction": best.get("direction"),
            "key": best.get("used_key"),
            "frm_len": best["frm_len"],
            "decrypted_hex": best["dec_hex"],
            "mic_ok": best.get("mic_ok"),
        }
        print(json.dumps(meta, ensure_ascii=False))

        # vypíše JSON LPP vo formáte TTN
        if best.get("lpp_score", 0) > 0 and best.get("data"):
            normalized = {k: norm_val(v) for k,v in best["data"].items()}
            print(json.dumps(normalized, ensure_ascii=False, sort_keys=True, indent=2))
            print()
        else:
            pass

if __name__ == "__main__":
    main()
