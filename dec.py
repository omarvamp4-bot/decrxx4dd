# -*- coding: utf-8 -*-
"""
Telegram Decryptor Bot
BY → OMAR 🥶┊Decrypt『🔓』
"""
import logging
import base64
import binascii
import zlib
import gzip
import json
import io
from datetime import datetime, timedelta

from aiogram import Bot, Dispatcher, types, F
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup
from aiogram.filters import CommandStart
from aiogram.fsm.storage.memory import MemoryStorage

# --- Config ---
BOT_TOKEN = "8472114101:AAFR3CR0mibB3k5tDRVBLAtB5pIZgbBqT64"
MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024  # 2GB
SESSION_TIMEOUT = 600  # seconds (10min)

logging.basicConfig(level=logging.INFO)

# --- State/session ---
user_sessions = {}

def set_user_state(user_id, state):
    user_sessions[user_id] = {
        "awaiting_for": state,
        "last_action_ts": datetime.utcnow()
    }

def clear_user_state(user_id):
    if user_id in user_sessions:
        del user_sessions[user_id]

def get_user_state(user_id):
    s = user_sessions.get(user_id)
    if s and (datetime.utcnow() - s["last_action_ts"]).total_seconds() > SESSION_TIMEOUT:
        clear_user_state(user_id)
        return None
    return s

# --- Keyboards ---
def home_keyboard():
    kb = [
        [InlineKeyboardButton(text="Decrypt HTTP CUSTOM 1", callback_data="dec:hc1")],
        [InlineKeyboardButton(text="Decrypt HTTP CUSTOM 2", callback_data="dec:hc2")],
        [InlineKeyboardButton(text="Decrypt V2RAY", callback_data="dec:v2ray")],
        [InlineKeyboardButton(text="Decrypt SOCKSIP", callback_data="dec:socksip")],
        [InlineKeyboardButton(text="Decrypt SLOW DNS", callback_data="dec:slowdns")],
        [InlineKeyboardButton(text="Decrypt NAPSTERNET", callback_data="dec:npv")],
        [InlineKeyboardButton(text="Exit", callback_data="exit")]
    ]
    return InlineKeyboardMarkup(inline_keyboard=kb)

def post_action_keyboard(last_mode):
    kb = [
        [InlineKeyboardButton(text="Back to Menu", callback_data="home")],
        [InlineKeyboardButton(text="Decrypt another", callback_data=f"dec:{last_mode}")],
        [InlineKeyboardButton(text="Exit", callback_data="exit")],
    ]
    return InlineKeyboardMarkup(inline_keyboard=kb)

# --- Utils ---
def is_text(buffer: bytes):
    try:
        text = buffer.decode("utf-8")
        return True, text
    except UnicodeDecodeError:
        try:
            text = buffer.decode("latin1")
            return True, text
        except Exception:
            return False, buffer

def pretty_json(text):
    try:
        obj = json.loads(text)
        return json.dumps(obj, indent=2, ensure_ascii=False)
    except Exception:
        return text[:4000]

def try_base64_decode(data):
    try:
        decoded = base64.b64decode(data)
        return True, decoded
    except Exception:
        return False, None

def try_hex_decode(data):
    try:
        decoded = binascii.unhexlify(data)
        return True, decoded
    except Exception:
        return False, None

def try_gzip_decode(data):
    try:
        out = gzip.decompress(data)
        return True, out
    except Exception:
        return False, None

def try_zlib_decode(data):
    try:
        out = zlib.decompress(data)
        return True, out
    except Exception:
        return False, None

def try_xor_bytes(data, key):
    return bytes([b ^ key for b in data])

# --- Decrypt Functions ---
def dec_simple(buffer, metadata=None):
    # HTTP CUSTOM 1: base64 or hex then JSON/INI/text
    audit = []
    raw = buffer
    if not isinstance(buffer, bytes):
        raw = buffer.encode('utf-8')
    # Try base64
    success, out = try_base64_decode(raw)
    if success:
        audit.append("base64 decoded")
        raw = out
    else:
        # Try hex
        success, out = try_hex_decode(raw)
        if success:
            audit.append("hex decoded")
            raw = out
    # Try decompress
    for f, name in [(try_zlib_decode, "zlib"), (try_gzip_decode, "gzip")]:
        success, out = f(raw)
        if success:
            audit.append(f"{name} decompressed")
            raw = out
            break
    # Try XOR simple keys
    for key in [0xFF, 0xAA]:
        try:
            xored = try_xor_bytes(raw, key)
            if b"{" in xored or b"host" in xored or b":" in xored:
                audit.append(f"xor({hex(key)})")
                raw = xored
                break
        except Exception:
            pass
    # Try text decode
    istext, txt = is_text(raw)
    if istext:
        try:
            # Try JSON
            js = json.loads(txt)
            result = pretty_json(txt)
            return {"success": True, "result": f"{result}\n\n[Audit: {' -> '.join(audit)}]", "error": ""}
        except Exception:
            # Fallback: INI/key:value
            return {"success": True, "result": f"{txt.strip()}\n\n[Audit: {' -> '.join(audit)}]", "error": ""}
    return {"success": False, "result": "", "error": f"Failed. Steps: {' -> '.join(audit) or 'none'}"}

def dec_hc2(buffer, metadata=None):
    # HTTP CUSTOM 2: auto-try many decodings and guess
    audit = []
    raw = buffer
    if not isinstance(buffer, bytes):
        raw = buffer.encode('utf-8')
    # Try base64
    success, out = try_base64_decode(raw)
    if success:
        audit.append("base64 decoded")
        raw = out
    else:
        # Try base85
        try:
            out = base64.b85decode(raw)
            audit.append("base85 decoded")
            raw = out
        except Exception:
            pass
    # Try ROT13
    istext, txt = is_text(raw)
    if istext:
        try:
            import codecs
            rot = codecs.decode(txt, 'rot_13')
            if "{" in rot or "host" in rot:  # crude check
                audit.append("rot13 decoded")
                raw = rot.encode('utf-8')
        except Exception:
            pass
    # Try decompress
    for f, name in [(try_zlib_decode, "zlib"), (try_gzip_decode, "gzip")]:
        success, out = f(raw)
        if success:
            audit.append(f"{name} decompressed")
            raw = out
            break
    # Try xor (dynamic)
    for key in range(1, 256):
        try:
            xored = try_xor_bytes(raw, key)
            if b"{" in xored or b"host" in xored or b"ssh" in xored:
                audit.append(f"xor({hex(key)})")
                raw = xored
                break
        except Exception:
            pass
    # Try text
    istext, txt = is_text(raw)
    if istext:
        # Try guess type
        if "ssh" in txt or "payload" in txt:
            audit.append("detected: ssh/payload")
        try:
            js = json.loads(txt)
            result = pretty_json(txt)
            return {"success": True, "result": f"{result}\n\n[Audit: {' -> '.join(audit)}]", "error": ""}
        except Exception:
            return {"success": True, "result": f"{txt.strip()}\n\n[Audit: {' -> '.join(audit)}]", "error": ""}
    return {"success": False, "result": "", "error": f"Failed. Steps: {' -> '.join(audit) or 'none'}"}

def dec_v2ray(buffer, metadata=None):
    # V2Ray: vmess://, vless://, trojan://, JSON
    audit = []
    istext, txt = is_text(buffer)
    if not istext:
        return {"success": False, "result": "", "error": "Not a valid text config"}
    txt = txt.strip()
    if txt.startswith("vmess://") or txt.startswith("vless://") or txt.startswith("trojan://"):
        proto = txt.split("://", 1)[0]
        b64part = txt.split("://", 1)[1].split()[0]
        try:
            data = base64.b64decode(b64part + "==")  # fix padding if missing
            s = data.decode("utf-8")
            js = json.loads(s)
            out = f"Protocol: {proto}\n"
            for k, v in js.items():
                out += f"{k}: {v}\n"
            audit.append("base64 decoded -> JSON")
            return {"success": True, "result": f"{out}\n\n[Audit: {' -> '.join(audit)}]", "error": ""}
        except Exception as e:
            return {"success": False, "result": "", "error": f"Parse error: {e}"}
    # Try JSON block
    try:
        js = json.loads(txt)
        out = "Protocol: v2ray (json)\n"
        for k, v in js.items():
            out += f"{k}: {v}\n"
        audit.append("JSON config")
        return {"success": True, "result": f"{out}\n\n[Audit: {' -> '.join(audit)}]", "error": ""}
    except Exception as e:
        return {"success": False, "result": "", "error": "Not recognized as vmess/vless/trojan or valid JSON"}
    
def dec_socksip(buffer, metadata=None):
    # SOCKS proxy list: ip:port:user:pass or JSON
    istext, txt = is_text(buffer)
    if not istext:
        return {"success": False, "result": "", "error": "Not a valid text file"}
    proxies = []
    lines = txt.strip().splitlines()
    for i, line in enumerate(lines):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            proxies.append(line)
    if proxies:
        out = "SOCKS Proxy List:\n"
        for idx, p in enumerate(proxies, 1):
            out += f"{idx}) {p}\n"
        return {"success": True, "result": out, "error": ""}
    # Try parse as JSON
    try:
        arr = json.loads(txt)
        if isinstance(arr, list):
            out = "SOCKS Proxy (json):\n"
            for idx, p in enumerate(arr, 1):
                out += f"{idx}) {p}\n"
            return {"success": True, "result": out, "error": ""}
    except Exception:
        pass
    return {"success": False, "result": "", "error": "No proxies extracted."}

def dec_slowdns(buffer, metadata=None):
    # SlowDNS: base64, host:port:secret or JSON
    istext, txt = is_text(buffer)
    if istext and ":" in txt:
        out = "SlowDNS Config:\n"
        lines = txt.strip().splitlines()
        for line in lines:
            if ":" in line:
                out += f"{line}\n"
        return {"success": True, "result": out, "error": ""}
    # Try base64
    success, out = try_base64_decode(buffer)
    if success:
        txt = out.decode("utf-8", errors="ignore")
        return dec_slowdns(txt.encode("utf-8"))
    # Try JSON
    try:
        js = json.loads(txt)
        return {"success": True, "result": pretty_json(txt), "error": ""}
    except Exception:
        pass
    return {"success": False, "result": "", "error": "No valid SlowDNS config found."}

def dec_npv(buffer, metadata=None):
    # Napsternet: npk, base64, NAPSTER/NPV marker
    audit = []
    istext, txt = is_text(buffer)
    if istext and ("NAPSTER" in txt or "NPV" in txt):
        audit.append("marker found")
        return {"success": True, "result": txt, "error": ""}
    # Try base64
    success, out = try_base64_decode(buffer)
    if success:
        istext, txt = is_text(out)
        if istext and ("NAPSTER" in txt or "NPV" in txt):
            audit.append("base64 decoded + marker found")
            return {"success": True, "result": txt, "error": ""}
    return {"success": False, "result": "", "error": "No NPV/Napsternet marker or valid config found."}

# --- Telegram Bot Logic ---
bot = Bot(token=BOT_TOKEN)
dp = Dispatcher(storage=MemoryStorage())

@dp.message(CommandStart())
async def start_handler(message: types.Message, state):
    clear_user_state(message.from_user.id)
    txt = "BY → OMAR 🥶┊Decrypt『🔓』\nWelcome! Choose an option:"
    await message.answer(txt, reply_markup=home_keyboard())

@dp.callback_query(F.data == "home")
async def home_menu_handler(call: types.CallbackQuery):
    clear_user_state(call.from_user.id)
    await call.message.edit_text("Choose an option:", reply_markup=home_keyboard())

@dp.callback_query(F.data == "exit")
async def exit_handler(call: types.CallbackQuery):
    clear_user_state(call.from_user.id)
    await call.message.edit_text("Goodbye! 👋")

@dp.callback_query(F.data.startswith("dec:"))
async def decrypt_choose_handler(call: types.CallbackQuery):
    mode = call.data.split(":", 1)[1]
    set_user_state(call.from_user.id, mode)
    msg = {
        "hc1": "Send the config file or paste the config text. (Supports up to 2GB; processed in-memory).",
        "hc2": "Send the config file or paste the config text. (Auto mode, 2GB max).",
        "v2ray": "Send the V2Ray config file or paste the vmess/vless link. (Processed in-memory, max 2GB)",
        "socksip": "Send SOCKS proxy list/file or paste text.",
        "slowdns": "Send SlowDNS config or host:port:secret.",
        "npv": "Send Napsternet file (.npk) or code.",
    }.get(mode, "Send file or text to decrypt.")
    await call.message.edit_text(msg)

@dp.message(F.document | F.text)
async def file_or_text_handler(message: types.Message, state):
    user_id = message.from_user.id
    session = get_user_state(user_id)
    if not session or not session.get("awaiting_for"):
        await message.reply("Please select the decryption mode first from the menu.", reply_markup=home_keyboard())
        return

    mode = session["awaiting_for"]
    buffer = None
    metadata = {}

    # 1. Handle file
    if message.document:
        if message.document.file_size > MAX_FILE_SIZE:
            await message.reply("❌ File too large. Max allowed: 2GB.")
            return
        file = await bot.get_file(message.document.file_id)
        file_stream = io.BytesIO()
        await bot.download_file(file.file_path, destination=file_stream)
        buffer = file_stream.getvalue()
        metadata["filename"] = message.document.file_name
    # 2. Handle text
    elif message.text:
        buffer = message.text.encode("utf-8")
        metadata["from_text"] = True

    # 3. Detect type
    istext, content = is_text(buffer)
    metadata["istext"] = istext

    # 4. Dispatch to decryptor
    decrypt_map = {
        "hc1": dec_simple,
        "hc2": dec_hc2,
        "v2ray": dec_v2ray,
        "socksip": dec_socksip,
        "slowdns": dec_slowdns,
        "npv": dec_npv,
    }
    func = decrypt_map.get(mode)
    if not func:
        await message.reply("Unknown decryption mode.")
        return

    # 5. Run decrypt
    try:
        res = func(buffer, metadata)
    except Exception as e:
        await message.reply(f"❌ Decryption failed with error: {e}")
        clear_user_state(user_id)
        return

    # 6. Output result
    if res.get("success"):
        out = res.get("result")
        if isinstance(out, dict) or isinstance(out, list):
            out = pretty_json(out)
        if len(out) < 3900:
            await message.reply(f"✅ Decryption successful!\n{out}", reply_markup=post_action_keyboard(mode))
        else:
            # كبير بزاف: سيفط كملف نص مؤقت
            f = io.BytesIO(out.encode('utf-8'))
            f.name = "decrypted.txt"
            await message.reply_document(document=f, caption="✅ Decryption successful!", reply_markup=post_action_keyboard(mode))
    else:
        err = res.get("error", "Unknown error.")
        await message.reply(f"❌ Decryption failed.\n{err}", reply_markup=post_action_keyboard(mode))
    # بعد العملية، رجع للمينو فقط لو باغي
    set_user_state(user_id, None)

if __name__ == "__main__":
    import asyncio
    asyncio.run(dp.start_polling(bot))
