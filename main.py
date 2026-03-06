import asyncio
import json
import html
import logging
import os
import random
import re
import secrets
import time
from datetime import datetime
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from owner_access import build_owner_reply, extract_owner_payload, is_owner_user, load_owner_id
from security_logic import (
    PASSPHRASE_DEFAULT_WORDS,
    PASSPHRASE_MAX_WORDS,
    PASSPHRASE_MIN_WORDS,
    evaluate_link_risk,
    evaluate_password_strength,
    generate_passphrase,
)
from telegram import (
    BotCommand,
    ChatPermissions,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    ReplyKeyboardMarkup,
    Update,
    User,
)
from telegram.error import BadRequest, Conflict, Forbidden
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes, MessageHandler, filters


logging.basicConfig(
    format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger("security_bot")

TOKEN_ENV_NAME = "TELEGRAM_BOT_TOKEN"
OWNER_ID_ENV_NAME = "TELEGRAM_OWNER_ID"
# Optional AI chat mode for owner private chat:
# set OWNER_AI_MODE=on and OPENAI_API_KEY to enable.
OWNER_AI_MODE_ENV_NAME = "OWNER_AI_MODE"
AI_API_KEY_ENV_NAME = "AI_API_KEY"
AI_CHAT_COMPLETIONS_URL_ENV_NAME = "AI_CHAT_COMPLETIONS_URL"
OPENAI_API_KEY_ENV_NAME = "OPENAI_API_KEY"
OPENAI_MODEL_ENV_NAME = "OPENAI_MODEL"
OPENAI_MODEL_FALLBACK = "gpt-4o-mini"
AI_CHAT_COMPLETIONS_URL_FALLBACK = "https://api.openai.com/v1/chat/completions"
# Optional direct fallback values (used if env vars are missing).
BOT_TOKEN_FALLBACK = ""
SECURITY_TIPS = (
    "Ø§Ø³ØªØ®Ø¯Ù…ÙŠ Ù…Ø¯ÙŠØ± ÙƒÙ„Ù…Ø§Øª Ù…Ø±ÙˆØ± Ù„Ø¥Ù†Ø´Ø§Ø¡ ÙƒÙ„Ù…Ø§Øª Ù‚ÙˆÙŠØ© ÙˆÙ…Ø®ØªÙ„ÙØ© Ù„ÙƒÙ„ Ø­Ø³Ø§Ø¨.",
    "Ø­Ø¯Ù‘Ø«ÙŠ Ø¨Ø±ÙŠØ¯ Ø§Ù„Ø§Ø³ØªØ±Ø¯Ø§Ø¯ ÙˆØ±Ù‚Ù… Ø§Ù„Ù‡Ø§ØªÙ Ø¨Ø´ÙƒÙ„ Ø¯ÙˆØ±ÙŠ ÙˆÙ„Ø§ ØªØ´Ø§Ø±ÙƒÙŠÙ‡Ù…Ø§.",
    "ÙØ¹Ù‘Ù„ÙŠ ØªÙ†Ø¨ÙŠÙ‡Ø§Øª ØªØ³Ø¬ÙŠÙ„ Ø§Ù„Ø¯Ø®ÙˆÙ„ Ù„ÙƒÙ„ Ø­Ø³Ø§Ø¨ Ù…Ù‡Ù….",
    "Ù„Ø§ ØªÙˆØ§ÙÙ‚ÙŠ Ø¹Ù„Ù‰ Ø·Ù„Ø¨Ø§Øª Ø§Ù„ØªØ­Ù‚Ù‚ Ø§Ù„Ø«Ù†Ø§Ø¦ÙŠ Ø§Ù„ØªÙŠ Ù„Ù… ØªØ¨Ø¯Ø¦ÙŠÙ‡Ø§ Ø¨Ù†ÙØ³Ùƒ.",
    "Ø±Ø§Ø¬Ø¹ÙŠ Ø§Ù„ØªØ·Ø¨ÙŠÙ‚Ø§Øª Ø§Ù„Ù…Ø±ØªØ¨Ø·Ø© Ø¨Ø§Ù„Ø­Ø³Ø§Ø¨ ÙˆØ§Ø­Ø°ÙÙŠ Ø£ÙŠ ØµÙ„Ø§Ø­ÙŠØ© Ù‚Ø¯ÙŠÙ…Ø©.",
    "Ø§Ø­ØªÙØ¸ÙŠ Ø¨Ø±ÙˆØ§Ø¨Ø· Ø§Ù„Ø¯Ø¹Ù… Ø§Ù„Ø±Ø³Ù…ÙŠØ© ÙÙŠ Ø§Ù„Ù…ÙØ¶Ù„Ø© Ø¨Ø¯Ù„ Ø§Ù„Ø¨Ø­Ø« Ø§Ù„Ø¹Ø´ÙˆØ§Ø¦ÙŠ ÙˆÙ‚Øª Ø§Ù„Ø·ÙˆØ§Ø±Ø¦.",
)
SECURITY_JOKES = (
    "ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ø§Ù„Ø¶Ø¹ÙŠÙØ© Ù…Ø«Ù„ Ø¨Ø§Ø¨ Ø²Ø¬Ø§Ø¬ ÙÙŠ Ø¨Ù†Ùƒ.",
    "Ù„Ùˆ ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ø§Ø³Ù… Ø§Ù„Ù‚Ø·Ø©ØŒ Ø§Ù„Ù‡ÙƒØ± Ù‡ÙŠØ¹Ø±Ù Ø§Ø³Ù… Ø§Ù„Ù‚Ø·Ø© Ù‚Ø¨Ù„ Ø§Ù„Ø¬ÙŠØ±Ø§Ù†.",
    "Ø±ÙˆØ§Ø¨Ø· Ø§Ù„ØªØµÙŠØ¯ Ù…Ø«Ù„ Ø§Ù„Ø¹Ø±ÙˆØ¶ Ø§Ù„Ù…Ø¨Ø§Ù„Øº ÙÙŠÙ‡Ø§: Ø´ÙƒÙ„Ù‡Ø§ Ù„Ø·ÙŠÙ ÙˆØ®Ø·ÙˆØ±ØªÙ‡Ø§ Ø¹Ø§Ù„ÙŠØ©.",
    "Ø§Ù„ØªØ­Ù‚Ù‚ Ø¨Ø®Ø·ÙˆØªÙŠÙ† Ù…Ø«Ù„ Ø­Ø²Ø§Ù… Ø§Ù„Ø£Ù…Ø§Ù†: Ø¨Ø³ÙŠØ· Ù„ÙƒÙ†Ù‡ ÙŠÙ†Ù‚Ø° ÙˆÙ‚Øª Ø§Ù„Ø¬Ø¯.",
)
OWNER_FRIENDLY_REPLIES = (
    "Ø£Ù†Ø§ Ù…Ø¹Ùƒ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ø§Ø­ÙƒÙŠ Ø¨Ø±Ø§Ø­ØªÙƒ ÙˆØ£Ù†Ø§ Ø£Ø³Ù…Ø¹Ùƒ.",
    "ÙˆÙ„Ø§ ÙŠÙ‡Ù…Ùƒ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ù†Ø±ØªØ¨Ù‡Ø§ Ø®Ø·ÙˆØ© Ø®Ø·ÙˆØ©.",
    "Ù…ÙˆØ¬ÙˆØ¯Ø© ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ù‚ÙˆÙ„ÙŠ Ø§Ù„Ù„ÙŠ Ø¨Ø®Ø§Ø·Ø±Ùƒ ÙˆØ£Ù†Ø§ Ù…Ø¹Ùƒ.",
)
FUN_IDEAS = (
    "Ø§Ø¹Ù…Ù„ÙŠ ØªØ­Ø¯ÙŠ ÙƒÙ„Ù…Ø© Ù…Ø±ÙˆØ±: Ø¬Ù…Ù„Ø© Ø³Ø±ÙŠØ© Ù…Ù† 4 ÙƒÙ„Ù…Ø§Øª + Ø±Ù‚Ù… + Ø±Ù…Ø².",
    "Ø§Ø¹Ù…Ù„ÙŠ Ù…Ø±Ø§Ø¬Ø¹Ø© Ø£Ù…Ø§Ù† Ø³Ø±ÙŠØ¹Ø© Ù„ÙƒÙ„ Ø­Ø³Ø§Ø¨ Ù…Ù‡Ù… Ø®Ù„Ø§Ù„ 10 Ø¯Ù‚Ø§Ø¦Ù‚.",
    "Ø§Ø¨Ø¹ØªÙŠ Ù„ØµØ¯ÙŠÙ‚Ø© Ù†ØµÙŠØ­Ø© Ø£Ù…Ø§Ù† ÙˆØ§Ø­Ø¯Ø© Ø§Ù„ÙŠÙˆÙ….",
    "Ø§Ø¹Ù…Ù„ÙŠ ÙŠÙˆÙ… Ø¨Ù„Ø§ Ø±ÙˆØ§Ø¨Ø· Ù…Ø´Ø¨ÙˆÙ‡Ø©: Ù„Ø§ ÙØªØ­ Ù„Ø£ÙŠ Ø±Ø§Ø¨Ø· Ù…Ø¬Ù‡ÙˆÙ„.",
    "Ø§ÙƒØªØ¨ÙŠ 3 Ø£Ø³Ø¦Ù„Ø© Ù„Ù„ØªØ£ÙƒØ¯ Ù…Ù† Ø§Ù„Ø±ÙˆØ§Ø¨Ø· Ù‚Ø¨Ù„ Ø§Ù„Ø¶ØºØ·.",
)
FUN_CHALLENGES = (
    "ØªØ­Ø¯ÙŠ Ø§Ù„ÙŠÙˆÙ…: ØºÙŠÙ‘Ø±ÙŠ ÙƒÙ„Ù…Ø© Ù…Ø±ÙˆØ± Ø­Ø³Ø§Ø¨ ÙˆØ§Ø­Ø¯ Ù…Ù‡Ù… Ø§Ù„Ø¢Ù†.",
    "ØªØ­Ø¯ÙŠ Ø§Ù„ÙŠÙˆÙ…: ÙØ¹Ù‘Ù„ÙŠ Ø§Ù„ØªØ­Ù‚Ù‚ Ø¨Ø®Ø·ÙˆØªÙŠÙ† ÙÙŠ Ø­Ø³Ø§Ø¨ Ù„Ù… ØªÙØ¹Ù„ÙŠÙ‡ Ø¨Ø¹Ø¯.",
    "ØªØ­Ø¯ÙŠ Ø§Ù„ÙŠÙˆÙ…: Ø§Ø­Ø°ÙÙŠ ØªØ·Ø¨ÙŠÙ‚Ù‹Ø§ Ù„Ù… ØªØ¹ÙˆØ¯ÙŠ ØªØ³ØªØ®Ø¯Ù…ÙŠÙ†Ù‡.",
    "ØªØ­Ø¯ÙŠ Ø§Ù„ÙŠÙˆÙ…: Ø±Ø§Ø¬Ø¹ÙŠ Ø§Ù„Ø¬Ù„Ø³Ø§Øª Ø§Ù„Ù†Ø´Ø·Ø© ÙˆØ§Ø·Ø±Ø¯ÙŠ Ø£ÙŠ Ø¬Ù‡Ø§Ø² ØºÙŠØ± Ù…Ø¹Ø±ÙˆÙ.",
)
MAGIC_ANSWERS = (
    "Ù†Ø¹Ù… ÙˆØ¨Ù‚ÙˆØ©!",
    "ØºØ§Ù„Ø¨Ù‹Ø§ Ù†Ø¹Ù…ØŒ Ù„ÙƒÙ† Ø±Ø§Ø¬Ø¹ÙŠ Ø§Ù„ØªÙØ§ØµÙŠÙ„.",
    "Ø§Ù„Ù†ØªÙŠØ¬Ø© ØºÙŠØ± ÙˆØ§Ø¶Ø­Ø© Ø§Ù„Ø¢Ù†ØŒ Ø¬Ø±Ø¨ÙŠ Ø¨Ø¹Ø¯ Ù‚Ù„ÙŠÙ„.",
    "Ø§Ù„Ø£ÙØ¶Ù„ Ù„Ø§ØŒ Ø§Ù„Ø®Ø·Ø© ØªØ­ØªØ§Ø¬ ØªØ¹Ø¯ÙŠÙ„.",
    "Ù„Ø§ ØªØ±Ø§Ù‡Ù†ÙŠÙ† Ø¹Ù„Ù‰ Ù‡Ø°Ø§ Ø§Ù„Ø®ÙŠØ§Ø± Ø§Ù„ÙŠÙˆÙ….",
)
RIDDLE_BANK = (
    ("Ø´ÙŠØ¡ ÙƒÙ„Ù…Ø§ Ø£Ø®Ø°ØªÙ Ù…Ù†Ù‡ ÙƒØ¨Ø±ØŒ Ù…Ø§ Ù‡ÙˆØŸ", ("Ø§Ù„Ø­ÙØ±Ø©", "Ø­ÙØ±Ù‡")),
    ("Ù…Ø§ Ù‡Ùˆ Ø§Ù„Ø´ÙŠØ¡ Ø§Ù„Ø°ÙŠ ÙŠÙ…Ø´ÙŠ Ø¨Ù„Ø§ Ø£Ø±Ø¬Ù„ ÙˆÙŠØ¨ÙƒÙŠ Ø¨Ù„Ø§ Ø¹ÙŠÙˆÙ†ØŸ", ("Ø§Ù„Ø³Ø­Ø§Ø¨", "Ø§Ù„ØºÙŠÙˆÙ…", "Ø§Ù„ØºÙŠÙ…")),
    ("Ù…Ø§ Ù‡Ùˆ Ø§Ù„Ø¨Ø§Ø¨ Ø§Ù„Ø°ÙŠ Ù„Ø§ ÙŠÙ…ÙƒÙ† ÙØªØ­Ù‡ØŸ", ("Ø§Ù„Ø¨Ø§Ø¨ Ø§Ù„Ù…ÙØªÙˆØ­",)),
    ("Ø´ÙŠØ¡ Ù„Ù‡ Ø£Ø³Ù†Ø§Ù† ÙˆÙ„Ø§ ÙŠØ¹Ø¶ØŒ Ù…Ø§ Ù‡ÙˆØŸ", ("Ø§Ù„Ù…Ø´Ø·",)),
)
OWNER_CHAT_GREETING_REPLIES = (
    "Ø£Ù‡Ù„Ù‹Ø§ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ù†ÙˆØ±ØªÙÙ†ÙŠ ðŸŒ· ÙƒÙŠÙ ÙŠÙˆÙ…ÙƒØŸ",
    "ÙŠØ§Ù‡Ù„Ø§ ÙÙŠÙƒ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ø£Ù†Ø§ Ù‡Ù†Ø§ Ù„Ùƒ.",
    "Ø£Ù‡Ù„ÙŠÙ† ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ø¬Ø§Ù‡Ø²Ø© Ø£Ø³Ù…Ø¹Ùƒ ÙˆØ£Ø³Ø§Ø¹Ø¯Ùƒ.",
)
OWNER_CHAT_SUPPORT_REPLIES = (
    "Ø­Ø§Ø³Ù‘Ø© ÙÙŠÙƒ ÙŠØ§ Ù…Ø§Ù„Ùƒ. Ø®Ø¯ÙŠ Ù†ÙØ³ Ø¹Ù…ÙŠÙ‚ØŒ ÙˆØ£Ù†Ø§ Ù…Ø¹Ùƒ Ø®Ø·ÙˆØ© Ø¨Ø®Ø·ÙˆØ©.",
    "Ù…ØªÙÙ‡Ù…Ø© Ø´Ø¹ÙˆØ±Ùƒ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ ÙˆØµØ¯Ù‚ÙŠÙ†ÙŠ Ø§Ù„Ø£Ù…ÙˆØ± ØªØªØ¸Ø¨Ø· ÙˆØ§Ø­Ø¯Ø© ÙˆØ§Ø­Ø¯Ø©.",
    "Ù…Ø§ Ø¹Ù„ÙŠÙƒ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ø£Ù†Ø§ Ø¬Ù†Ø¨Ùƒ. Ù†Ø­Ø§ÙˆÙ„ Ø³ÙˆØ§ Ø¨Ù‡Ø¯ÙˆØ¡.",
)
OWNER_CHAT_THANKS_REPLIES = (
    "Ø§Ù„Ø¹ÙÙˆ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ù‡Ø°Ø§ Ø£Ù‚Ù„ Ø´ÙŠØ¡.",
    "ØªØ³ØªØ§Ù‡Ù„ÙŠ ÙƒÙ„ Ø®ÙŠØ± ÙŠØ§ Ù…Ø§Ù„Ùƒ ðŸ¤",
    "Ø£ÙŠ ÙˆÙ‚Øª ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ø£Ù†Ø§ Ù…ÙˆØ¬ÙˆØ¯Ø© Ù„Ùƒ.",
)
OWNER_CHAT_LOVE_REPLIES = (
    "ÙŠØ§ Ù‚Ù„Ø¨ÙŠ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ ÙˆØ¬ÙˆØ¯Ùƒ Ù„Ø·ÙŠÙ Ø¬Ø¯Ù‹Ø§ ðŸŒ¸",
    "ÙˆØ§Ù†ØªÙŠ Ø£Ø­Ù„Ù‰ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ø±ÙØ¹ØªÙŠ Ø§Ù„Ù…Ø¹Ù†ÙˆÙŠØ§Øª.",
    "ÙƒÙ„Ø§Ù…Ùƒ Ø¬Ù…ÙŠÙ„ ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ø®Ù„ÙŠ ÙŠÙˆÙ…Ùƒ Ù„Ø·ÙŠÙ.",
)
OWNER_CHAT_DEFAULT_REPLIES = (
    "ÙÙ‡Ù…ØªÙƒ ÙŠØ§ Ù…Ø§Ù„Ùƒ. ÙƒÙ…Ù‘Ù„ÙŠ ÙˆØ£Ù†Ø§ Ù…Ø¹Ùƒ.",
    "ØªÙ…Ø§Ù… ÙŠØ§ Ù…Ø§Ù„ÙƒØŒ Ù‚ÙˆÙ„ÙŠ ØªØ¨ÙŠÙ† Ù†ÙƒÙ…Ù„ ÙƒÙŠÙ.",
    "Ø­Ù„ÙˆØŒ Ù†Ù‚Ø¯Ø± Ù†Ø­Ù„Ù‡Ø§ Ù…Ø¹ Ø¨Ø¹Ø¶ Ø¨Ø³Ù‡ÙˆÙ„Ø©.",
)
QUIZ_BANK = (
    ("Ù…Ø§ Ø¹Ø§ØµÙ…Ø© Ø§Ù„ÙŠØ§Ø¨Ø§Ù†ØŸ\nØ£) Ø³ÙŠÙˆÙ„\nØ¨) Ø·ÙˆÙƒÙŠÙˆ\nØ¬) Ø¨ÙƒÙŠÙ†", ("Ø¨", "Ø·ÙˆÙƒÙŠÙˆ")),
    ("Ø£ÙŠ ÙƒÙˆÙƒØ¨ ÙŠÙØ¹Ø±Ù Ø¨Ø§Ù„ÙƒÙˆÙƒØ¨ Ø§Ù„Ø£Ø­Ù…Ø±ØŸ\nØ£) Ø§Ù„Ù…Ø±ÙŠØ®\nØ¨) Ø§Ù„Ø²Ù‡Ø±Ø©\nØ¬) Ø¹Ø·Ø§Ø±Ø¯", ("Ø£", "Ø§Ù„Ù…Ø±ÙŠØ®")),
    ("ÙƒÙ… Ø¹Ø¯Ø¯ Ø£ÙŠØ§Ù… Ø§Ù„Ø£Ø³Ø¨ÙˆØ¹ØŸ\nØ£) 5\nØ¨) 6\nØ¬) 7", ("Ø¬", "7", "Ø³Ø¨Ø¹Ø©")),
    ("Ù…Ø§ Ù†Ø§ØªØ¬ 9 Ã— 8 ØŸ\nØ£) 72\nØ¨) 81\nØ¬) 64", ("Ø£", "72")),
    ("Ù„ØºØ© Ø¨Ø§ÙŠØ«ÙˆÙ† ØªØ¹ØªØ¨Ø±:\nØ£) Ø³ÙŠØ§Ø±Ø©\nØ¨) Ù„ØºØ© Ø¨Ø±Ù…Ø¬Ø©\nØ¬) Ù„Ø¹Ø¨Ø©", ("Ø¨", "Ù„ØºØ© Ø¨Ø±Ù…Ø¬Ø©", "Ø¨Ø±Ù…Ø¬Ø©")),
)
WORD_PUZZLE_BANK = (
    ("Ø±ØªØ¨ÙŠ Ø§Ù„Ø­Ø±ÙˆÙ Ù„ØªÙƒÙˆÙŠÙ† ÙƒÙ„Ù…Ø©: Ø§ Ù… Ø§ Ù†", ("Ø§Ù…Ø§Ù†", "Ø£Ù…Ø§Ù†")),
    ("Ø±ØªØ¨ÙŠ Ø§Ù„Ø­Ø±ÙˆÙ Ù„ØªÙƒÙˆÙŠÙ† ÙƒÙ„Ù…Ø©: Ù… Ùˆ Ø± Ø± Ø© Ùƒ Ù„ Ù…", ("ÙƒÙ„Ù…Ø© Ù…Ø±ÙˆØ±", "ÙƒÙ„Ù…Ù‡ Ù…Ø±ÙˆØ±")),
    ("Ø±ØªØ¨ÙŠ Ø§Ù„Ø­Ø±ÙˆÙ Ù„ØªÙƒÙˆÙŠÙ† ÙƒÙ„Ù…Ø©: Ø· Ø§ Ø¨ Øª Ø±", ("Ø±Ø§Ø¨Ø·",)),
    ("Ø±ØªØ¨ÙŠ Ø§Ù„Ø­Ø±ÙˆÙ Ù„ØªÙƒÙˆÙŠÙ† ÙƒÙ„Ù…Ø©: Ù† Ø§ Ù… Ø§ ÙŠ Ø¨ Ø±", ("Ø¨ÙŠØ§Ù†Ø§Øª",)),
    ("Ø±ØªØ¨ÙŠ Ø§Ù„Ø­Ø±ÙˆÙ Ù„ØªÙƒÙˆÙŠÙ† ÙƒÙ„Ù…Ø©: Ù‚ Ù‚ Ø­ Øª ÙŠ", ("ØªØ­Ù‚ÙŠÙ‚",)),
)
NON_OWNER_PRIVATE_MESSAGE = "Ù‡Ø°Ø§ Ø§Ù„Ø£Ù…Ø± Ù…ØªØ§Ø­ Ù„Ù„Ù…Ø§Ù„Ùƒ ÙÙ‚Ø·."
MAIN_MENU_TEXT = (
    "Ø§Ù„Ù‚Ø§Ø¦Ù…Ø©:\n"
    "1) Ø§Ù„Ø£Ù„Ø¹Ø§Ø¨\n"
    "2) Ø¯Ø±Ø¯Ø´Ø©\n"
    "3) ÙØ­Øµ ÙƒÙ„Ù…Ø© <Ù†Ù…ÙˆØ°Ø¬>\n"
    "4) ØªØ°ÙƒÙŠØ± <Ø³Ø§Ø¹Ø§Øª>\n"
    "5) Ù†ÙƒØªØ©"
)

START_WELCOME_TEXT = (
    "ðŸ‘‹ Ø£Ù‡Ù„Ø§Ù‹ Ø¨Ùƒ\n\n"
    "Ø£Ù†Ø§ Ø¨ÙˆØª Ø¥Ø¯Ø§Ø±Ø© ÙˆØ­Ù…Ø§ÙŠØ© Ø§Ù„Ø¬Ø±ÙˆØ¨Ø§ØªØŒ Ø£Ø³Ø§Ø¹Ø¯ ÙÙŠ ØªÙ†Ø¸ÙŠÙ… Ø§Ù„Ø¯Ø±Ø¯Ø´Ø© ÙˆÙ…Ù†Ø¹ Ø§Ù„Ø³Ø¨Ø§Ù… ÙˆØ§Ù„Ù…Ø®Ø§Ù„ÙØ§Øª.\n\n"
    "ðŸ“Œ Ø­Ø§ÙØ¸ Ø¹Ù„Ù‰ Ø§Ø­ØªØ±Ø§Ù… Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† Ù„ÙŠØ³ØªÙ…ØªØ¹ Ø§Ù„Ø¬Ù…ÙŠØ¹ Ø¨Ø¨ÙŠØ¦Ø© Ù‡Ø§Ø¯Ø¦Ø© ÙˆÙ…Ù†Ø¸Ù…Ø©.\n\n"
    "ÙŠÙ…ÙƒÙ†Ùƒ Ø§Ø³ØªØ®Ø¯Ø§Ù… Ø§Ù„Ø£Ø²Ø±Ø§Ø± Ø¨Ø§Ù„Ø£Ø³ÙÙ„ Ù„Ù…Ø¹Ø±ÙØ© Ø§Ù„Ù…Ø²ÙŠØ¯ Ø£Ùˆ Ø¥Ø¶Ø§ÙØ© Ø§Ù„Ø¨ÙˆØª Ø¥Ù„Ù‰ Ø¬Ø±ÙˆØ¨Ùƒ."
)
RULES_TEXT = (
    "ðŸ“œ Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†:\n"
    "1. Ù…Ù…Ù†ÙˆØ¹ Ø§Ù„Ø³Ø¨Ø§Ù… ÙˆØ§Ù„Ø¥Ø¹Ù„Ø§Ù†Ø§Øª.\n"
    "2. Ù…Ù…Ù†ÙˆØ¹ Ø§Ù„Ø£Ù„ÙØ§Ø¸ Ø§Ù„Ù…Ø³ÙŠØ¦Ø© Ø£Ùˆ Ø§Ù„ØªÙ†Ù…Ø±.\n"
    "3. Ø§Ø­ØªØ±Ø§Ù… Ø§Ù„Ù…Ø´Ø±ÙÙŠÙ† ÙˆØ£Ø¹Ø¶Ø§Ø¡ Ø§Ù„Ø¬Ø±ÙˆØ¨.\n"
    "4. Ø¹Ø¯Ù… Ù†Ø´Ø± Ø±ÙˆØ§Ø¨Ø· Ù…Ø´Ø¨ÙˆÙ‡Ø©."
)
ALL_COMMANDS_TEXT = (
    "âš™ï¸ Ø¬Ù…ÙŠØ¹ Ø§Ù„Ø£ÙˆØ§Ù…Ø±:\n\n"
    "ðŸ›¡ï¸ Ø§Ù„Ø¥Ø¯Ø§Ø±Ø©:\n"
    "/Ø·Ø±Ø¯ /Ø­Ø¸Ø± /Ø§Ù„ØºØ§Ø¡_Ø§Ù„Ø­Ø¸Ø± /ØªÙ‚ÙŠÙŠØ¯ /ÙÙƒ_Ø§Ù„ØªÙ‚ÙŠÙŠØ¯ /ÙƒØªÙ… /Ø§Ù„ØºØ§Ø¡_Ø§Ù„ÙƒØªÙ…\n"
    "/Ø±ÙØ¹_Ø§Ø¯Ù…Ù† /ØªÙ†Ø²ÙŠÙ„_Ø§Ø¯Ù…Ù† /ØªØ­Ø°ÙŠØ± /Ù…Ø³Ø­_Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª /Ø¹Ø¯Ø¯_Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª /Ø³Ø¬Ù„_Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª\n\n"
    "ðŸ”’ Ø§Ù„Ù‚ÙÙ„ ÙˆØ§Ù„Ù…Ù†Ø¹:\n"
    "/Ù‚ÙÙ„_Ø§Ù„Ø¯Ø±Ø¯Ø´Ø© /ÙØªØ­_Ø§Ù„Ø¯Ø±Ø¯Ø´Ø© /Ù‚ÙÙ„_Ø§Ù„Ø±ÙˆØ§Ø¨Ø· /ÙØªØ­_Ø§Ù„Ø±ÙˆØ§Ø¨Ø·\n"
    "/Ù‚ÙÙ„_Ø§Ù„ØµÙˆØ± /ÙØªØ­_Ø§Ù„ØµÙˆØ± /Ù‚ÙÙ„_Ø§Ù„ÙÙŠØ¯ÙŠÙˆ /ÙØªØ­_Ø§Ù„ÙÙŠØ¯ÙŠÙˆ\n"
    "/Ù‚ÙÙ„_Ø§Ù„Ù…Ù„ØµÙ‚Ø§Øª /ÙØªØ­_Ø§Ù„Ù…Ù„ØµÙ‚Ø§Øª /Ù‚ÙÙ„_Ø§Ù„Ù…ØªØ­Ø±ÙƒØ© /ÙØªØ­_Ø§Ù„Ù…ØªØ­Ø±ÙƒØ©\n"
    "/Ø§Ù„ÙƒÙ„Ù…Ø§Øª_Ø§Ù„Ù…Ø­Ø¸ÙˆØ±Ø© /Ø§Ø¶Ø§ÙØ©_ÙƒÙ„Ù…Ø© <ÙƒÙ„Ù…Ø©> /Ø­Ø°Ù_ÙƒÙ„Ù…Ø© <ÙƒÙ„Ù…Ø©>\n\n"
    "ðŸ‘‹ Ø§Ù„ØªØ±Ø­ÙŠØ¨:\n"
    "/ØªØ¹ÙŠÙŠÙ†_Ø±Ø³Ø§Ù„Ø©_Ø§Ù„ØªØ±Ø­ÙŠØ¨ <Ù†Øµ>\n"
    "/ØªØ¹ÙŠÙŠÙ†_Ø±Ø§Ø¨Ø·_Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† <link>\n"
    "/ØªØ¹ÙŠÙŠÙ†_ØµÙˆØ±Ø©_Ø§Ù„ØªØ±Ø­ÙŠØ¨ <image_url>\n\n"
    "ðŸ§¹ Ø§Ù„ØªÙ†Ø¸ÙŠÙ:\n"
    "/Ø­Ø°Ù_Ø±Ø³Ø§Ù„Ø© /ØªÙ†Ø¸ÙŠÙ_Ø§Ù„Ø±Ø³Ø§Ø¦Ù„ /Ø­Ø°Ù_Ø±Ø³Ø§Ø¦Ù„_Ø¹Ø¶Ùˆ\n\n"
    "ðŸ“Š Ø§Ù„Ù…Ø¹Ù„ÙˆÙ…Ø§Øª:\n"
    "/Ø§Ù„Ø§Ø­ØµØ§Ø¦ÙŠØ§Øª /Ø§Ù„Ù…Ø´Ø±ÙÙŠÙ† /Ù…Ø¹Ù„ÙˆÙ…Ø§Øª_Ø¹Ø¶Ùˆ /Ø§ÙŠØ¯ÙŠ\n\n"
    "ðŸŽ® Ø§Ù„Ø£Ù„Ø¹Ø§Ø¨ ÙˆØ§Ù„ØªÙØ§Ø¹Ù„:\n"
    "/Ù„Ø¹Ø¨Ø© /Ø³Ø¤Ø§Ù„ /ØªØ­Ø¯ÙŠ /ØªØ±ØªÙŠØ¨_Ø§Ù„ÙØ§Ø¦Ø²ÙŠÙ† /Ù†Ù‚Ø§Ø·ÙŠ\n\n"
    "ðŸ§  Ø§Ù„Ø£ÙˆØ§Ù…Ø± Ø§Ù„Ø£Ø³Ø§Ø³ÙŠØ© Ø§Ù„Ù‚Ø¯ÙŠÙ…Ø©:\n"
    "/start /help /password /phishing /passphrase /tip /joke /remind /stopremind"
)
ABOUT_BOT_TEXT = (
    "â„¹ï¸ Ø¹Ù† Ø§Ù„Ø¨ÙˆØª:\n"
    "Ø¨ÙˆØª Ù„Ø­Ù…Ø§ÙŠØ© ÙˆØ¥Ø¯Ø§Ø±Ø© Ø§Ù„Ø¬Ø±ÙˆØ¨Ø§ØªØŒ ÙŠØ³Ø§Ø¹Ø¯ Ø¹Ù„Ù‰ ØªÙ‚Ù„ÙŠÙ„ Ø§Ù„Ø³Ø¨Ø§Ù… ÙˆØªÙ†Ø¸ÙŠÙ… Ø§Ù„Ø¯Ø±Ø¯Ø´Ø© ÙˆØªÙ‚Ø¯ÙŠÙ… Ø£Ø¯ÙˆØ§Øª Ù…ÙÙŠØ¯Ø© Ù„Ù„Ø£Ø¹Ø¶Ø§Ø¡."
)
HELP_TEXT = (
    "ðŸ†˜ Ù…Ø³Ø§Ø¹Ø¯Ø©:\n"
    "Ø£Ø±Ø³Ù„ /start Ù„Ø¹Ø±Ø¶ Ø§Ù„Ù‚Ø§Ø¦Ù…Ø© Ø§Ù„ØªØ±Ø­ÙŠØ¨ÙŠØ©.\n"
    "ÙˆÙ„Ùˆ Ø§Ø­ØªØ¬Øª Ø´Ø±Ø­ Ø£Ù…Ø± Ù…Ø¹ÙŠÙ‘Ù†ØŒ Ø§ÙƒØªØ¨ Ø§Ø³Ù…Ù‡ Ù…Ø¨Ø§Ø´Ø±Ø©."
)
START_MENU_ACTIONS = {
    "start_rules": RULES_TEXT,
    "start_commands": ALL_COMMANDS_TEXT,
    "start_about": ABOUT_BOT_TEXT,
    "start_help": HELP_TEXT,
}

PASSWORD_RECOMMENDATION_AR = {
    "Use at least 16 characters for stronger security.": "Ø§Ø³ØªØ®Ø¯Ù…ÙŠ 16 Ø­Ø±ÙÙ‹Ø§ Ø¹Ù„Ù‰ Ø§Ù„Ø£Ù‚Ù„ Ù„Ø­Ù…Ø§ÙŠØ© Ø£Ù‚ÙˆÙ‰.",
    "Increase length to at least 16 characters.": "Ø²ÙˆØ¯ÙŠ Ø·ÙˆÙ„ ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ø¥Ù„Ù‰ 16 Ø­Ø±ÙÙ‹Ø§ Ø¹Ù„Ù‰ Ø§Ù„Ø£Ù‚Ù„.",
    "Mix uppercase and lowercase letters.": "Ø§Ø®Ù„Ø·ÙŠ Ø¨ÙŠÙ† Ø§Ù„Ø­Ø±ÙˆÙ Ø§Ù„ÙƒØ¨ÙŠØ±Ø© ÙˆØ§Ù„ØµØºÙŠØ±Ø©.",
    "Include at least one number.": "Ø£Ø¶ÙŠÙÙŠ Ø±Ù‚Ù…Ù‹Ø§ ÙˆØ§Ø­Ø¯Ù‹Ø§ Ø¹Ù„Ù‰ Ø§Ù„Ø£Ù‚Ù„.",
    "Include symbols like !@#$%^&*.": "Ø£Ø¶ÙŠÙÙŠ Ø±Ù…ÙˆØ²Ù‹Ø§ Ù…Ø«Ù„ !@#$%^&*.",
    "Avoid common words, keyboard patterns, or fully numeric passwords.": "ØªØ¬Ù†Ø¨ÙŠ Ø§Ù„ÙƒÙ„Ù…Ø§Øª Ø§Ù„Ø´Ø§Ø¦Ø¹Ø© ÙˆØ£Ù†Ù…Ø§Ø· Ù„ÙˆØ­Ø© Ø§Ù„Ù…ÙØ§ØªÙŠØ­ ÙˆÙƒÙ„Ù…Ø§Øª Ø§Ù„Ù…Ø±ÙˆØ± Ø§Ù„Ø±Ù‚Ù…ÙŠØ© ÙÙ‚Ø·.",
    "Avoid repeated character patterns like aaa or 111.": "ØªØ¬Ù†Ø¨ÙŠ ØªÙƒØ±Ø§Ø± Ø§Ù„Ø­Ø±ÙˆÙ Ù…Ø«Ù„ aaa Ø£Ùˆ 111.",
    "Increase character variety and avoid repeated blocks.": "Ù†ÙˆÙ‘Ø¹ÙŠ Ø§Ù„Ø­Ø±ÙˆÙ ÙˆØªØ¬Ù†Ø¨ÙŠ Ø§Ù„Ù…Ù‚Ø§Ø·Ø¹ Ø§Ù„Ù…ØªÙƒØ±Ø±Ø©.",
    "Avoid sequential patterns like 1234, abcd, or qwerty.": "ØªØ¬Ù†Ø¨ÙŠ Ø§Ù„ØªØ³Ù„Ø³Ù„Ø§Øª Ù…Ø«Ù„ 1234 Ø£Ùˆ abcd Ø£Ùˆ qwerty.",
    "Avoid year-based passwords.": "ØªØ¬Ù†Ø¨ÙŠ ÙƒÙ„Ù…Ø§Øª Ø§Ù„Ù…Ø±ÙˆØ± Ø§Ù„Ù…Ø¨Ù†ÙŠØ© Ø¹Ù„Ù‰ Ø³Ù†Ø©.",
    "Use a less predictable combination to improve entropy.": "Ø§Ø³ØªØ®Ø¯Ù…ÙŠ ØªØ±ÙƒÙŠØ¨Ø© Ø£ØµØ¹Ø¨ ØªÙˆÙ‚Ø¹Ù‹Ø§ Ù„Ø²ÙŠØ§Ø¯Ø© Ø§Ù„Ù‚ÙˆØ©.",
    "Numeric-only passwords are easy to crack. Add letters and symbols.": "ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ø§Ù„Ø±Ù‚Ù…ÙŠØ© ÙÙ‚Ø· Ø³Ù‡Ù„Ø© Ø§Ù„ÙƒØ³Ø±. Ø£Ø¶ÙŠÙÙŠ Ø­Ø±ÙˆÙÙ‹Ø§ ÙˆØ±Ù…ÙˆØ²Ù‹Ø§.",
}

LINK_REASON_AR = {
    "URL is too long and likely malformed.": "Ø§Ù„Ø±Ø§Ø¨Ø· Ø·ÙˆÙŠÙ„ Ø¬Ø¯Ù‹Ø§ ÙˆÙ‚Ø¯ ÙŠÙƒÙˆÙ† ØºÙŠØ± Ø·Ø¨ÙŠØ¹ÙŠ.",
    "Missing URL scheme (http/https).": "Ø§Ù„Ø±Ø§Ø¨Ø· Ø¨Ø¯ÙˆÙ† Ø¨Ø§Ø¯Ø¦Ø© ÙˆØ§Ø¶Ø­Ø© (http/https).",
    "URL is not using HTTPS.": "Ø§Ù„Ø±Ø§Ø¨Ø· Ù„Ø§ ÙŠØ³ØªØ®Ø¯Ù… HTTPS.",
    "Unexpected URL scheme.": "Ù†ÙˆØ¹ Ø§Ù„Ø±Ø§Ø¨Ø· ØºÙŠØ± Ù…Ø¹ØªØ§Ø¯.",
    "Host is missing or malformed.": "Ø§Ø³Ù… Ø§Ù„Ù†Ø·Ø§Ù‚ Ù…ÙÙ‚ÙˆØ¯ Ø£Ùˆ ØºÙŠØ± ØµØ­ÙŠØ­.",
    "Uses direct IP address instead of a normal domain.": "ÙŠØ³ØªØ®Ø¯Ù… Ø¹Ù†ÙˆØ§Ù† IP Ù…Ø¨Ø§Ø´Ø± Ø¨Ø¯Ù„ Ø§Ø³Ù… Ù†Ø·Ø§Ù‚ Ø·Ø¨ÙŠØ¹ÙŠ.",
    "Targets a private/local IP which is commonly abused in scam instructions.": "ÙŠØ´ÙŠØ± Ø¥Ù„Ù‰ Ø¹Ù†ÙˆØ§Ù† Ù…Ø­Ù„ÙŠ/Ø®Ø§Øµ ÙˆÙ‡Ø°Ø§ Ø´Ø§Ø¦Ø¹ ÙÙŠ Ø§Ù„Ø±ÙˆØ§Ø¨Ø· Ø§Ù„Ø®Ø§Ø¯Ø¹Ø©.",
    "Contains punycode, possible lookalike domain.": "ÙŠØ­ØªÙˆÙŠ Ø¹Ù„Ù‰ Punycode ÙˆÙ‚Ø¯ ÙŠÙƒÙˆÙ† Ù†Ø·Ø§Ù‚Ù‹Ø§ Ù…Ù…ÙˆÙ‡Ù‹Ø§.",
    "Domain has many hyphens, often seen in phishing links.": "Ø§Ù„Ù†Ø·Ø§Ù‚ ÙŠØ­ØªÙˆÙŠ Ø´Ø±Ø·Ø§Øª ÙƒØ«ÙŠØ±Ø© ÙˆÙ‡Ø°Ø§ Ø´Ø§Ø¦Ø¹ ÙÙŠ Ø§Ù„ØªØµÙŠØ¯.",
    "Domain is unusually long.": "Ø§Ù„Ù†Ø·Ø§Ù‚ Ø·ÙˆÙŠÙ„ Ø¨Ø´ÙƒÙ„ ØºÙŠØ± Ù…Ø¹ØªØ§Ø¯.",
    "Domain has many subdomains and can be misleading.": "Ø§Ù„Ù†Ø·Ø§Ù‚ ÙÙŠÙ‡ Ù…Ø³ØªÙˆÙŠØ§Øª ÙØ±Ø¹ÙŠØ© ÙƒØ«ÙŠØ±Ø© ÙˆÙ‚Ø¯ ÙŠÙƒÙˆÙ† Ù…Ø¶Ù„Ù„Ù‹Ø§.",
    "Domain uses a commonly abused TLD.": "Ø§Ù„Ù†Ø·Ø§Ù‚ ÙŠØ³ØªØ®Ø¯Ù… Ø§Ù…ØªØ¯Ø§Ø¯Ù‹Ø§ Ø´Ø§Ø¦Ø¹Ù‹Ø§ ÙÙŠ Ø§Ù„Ø§Ø­ØªÙŠØ§Ù„.",
    "Uses a URL shortener, hiding the final destination.": "ÙŠØ³ØªØ®Ø¯Ù… Ø§Ø®ØªØµØ§Ø± Ø±ÙˆØ§Ø¨Ø· ÙŠØ®ÙÙŠ Ø§Ù„ÙˆØ¬Ù‡Ø© Ø§Ù„Ø­Ù‚ÙŠÙ‚ÙŠØ©.",
    "Domain contains non-ASCII characters that can spoof brand names.": "Ø§Ù„Ù†Ø·Ø§Ù‚ ÙŠØ­ØªÙˆÙŠ Ø­Ø±ÙˆÙÙ‹Ø§ ØºÙŠØ± Ù‚ÙŠØ§Ø³ÙŠØ© Ù‚Ø¯ ØªÙ‚Ù„Ø¯ Ø£Ø³Ù…Ø§Ø¡ Ø¹Ù„Ø§Ù…Ø§Øª ØªØ¬Ø§Ø±ÙŠØ©.",
    "Contains embedded credentials in the URL.": "Ø§Ù„Ø±Ø§Ø¨Ø· ÙŠØ­ØªÙˆÙŠ Ø¨ÙŠØ§Ù†Ø§Øª Ø§Ø¹ØªÙ…Ø§Ø¯ Ù…Ø¯Ù…Ø¬Ø©.",
    "Contains high-pressure account keywords.": "Ø§Ù„Ø±Ø§Ø¨Ø· ÙŠØ­ØªÙˆÙŠ ÙƒÙ„Ù…Ø§Øª Ø§Ø³ØªØ¹Ø¬Ø§Ù„ Ù…Ø±ØªØ¨Ø·Ø© Ø¨Ø§Ù„Ø­Ø³Ø§Ø¨.",
    "Contains multiple urgency keywords often used in phishing.": "Ø§Ù„Ø±Ø§Ø¨Ø· ÙŠØ­ØªÙˆÙŠ Ø¹Ø¯Ø© ÙƒÙ„Ù…Ø§Øª Ø§Ø³ØªØ¹Ø¬Ø§Ù„ Ø´Ø§Ø¦Ø¹Ø© ÙÙŠ Ø§Ù„ØªØµÙŠØ¯.",
    "Very long link can hide suspicious segments.": "Ø§Ù„Ø±Ø§Ø¨Ø· Ø§Ù„Ø·ÙˆÙŠÙ„ Ù‚Ø¯ ÙŠØ®ÙÙŠ Ø£Ø¬Ø²Ø§Ø¡ Ù…Ø´Ø¨ÙˆÙ‡Ø©.",
    "Contains whitespace, which is uncommon for legitimate links.": "Ø§Ù„Ø±Ø§Ø¨Ø· ÙŠØ­ØªÙˆÙŠ Ù…Ø³Ø§ÙØ§Øª ÙˆÙ‡Ø°Ø§ ØºÙŠØ± Ù…Ø¹ØªØ§Ø¯ Ù„Ù„Ø±ÙˆØ§Ø¨Ø· Ø§Ù„Ø³Ù„ÙŠÙ…Ø©.",
}

MAX_PASSWORD_SAMPLE_LENGTH = 256

ADMIN_STATUSES = {"administrator", "creator"}
WARN_LIMIT = 3
SPAM_WINDOW_SECONDS = 8
SPAM_MESSAGES_LIMIT = 5
DUPLICATE_WINDOW_SECONDS = 120
DUPLICATE_REPEAT_LIMIT = 3
MAX_MESSAGE_LENGTH_DEFAULT = 500
AUTO_RESTRICT_SECONDS = 600
CAPTCHA_TIMEOUT_SECONDS = 120
RAPID_JOIN_WINDOW_SECONDS = 60
RAPID_JOIN_LIMIT = 5
HELP_MENTION_COOLDOWN_SECONDS = 45
DAILY_REPORT_SECONDS = 86400
WEEKLY_REPORT_SECONDS = 86400 * 7
MAX_EVENT_TIMELINE = 20000
MAX_USER_TIMELINE = 30000
BAD_WORDS_DEFAULT = {
    "ÙƒÙ„Ø¨",
    "Ø­Ù…Ø§Ø±",
    "ØºØ¨ÙŠ",
    "ØªØ§ÙÙ‡",
    "Ù‚Ø°Ø±",
    "shit",
    "fuck",
    "bitch",
}
URL_REGEX = re.compile(r"(https?://|www\.|t\.me/|telegram\.me/)", re.IGNORECASE)
GROUP_INVITE_REGEX = re.compile(r"(t\.me/(joinchat|\+)|telegram\.me/joinchat)", re.IGNORECASE)

FULL_CHAT_PERMISSIONS = ChatPermissions(
    can_send_messages=True,
    can_send_audios=True,
    can_send_documents=True,
    can_send_photos=True,
    can_send_videos=True,
    can_send_video_notes=True,
    can_send_voice_notes=True,
    can_send_polls=True,
    can_send_other_messages=True,
    can_add_web_page_previews=True,
    can_invite_users=True,
    can_pin_messages=False,
    can_manage_topics=True,
)
MUTED_CHAT_PERMISSIONS = ChatPermissions(
    can_send_messages=False,
    can_send_audios=False,
    can_send_documents=False,
    can_send_photos=False,
    can_send_videos=False,
    can_send_video_notes=False,
    can_send_voice_notes=False,
    can_send_polls=False,
    can_send_other_messages=False,
    can_add_web_page_previews=False,
    can_invite_users=False,
    can_pin_messages=False,
    can_manage_topics=False,
)




def random_security_joke() -> str:
    return random.choice(SECURITY_JOKES)


def maybe_add_joke(lines: list[str], chance: float = 0.18) -> list[str]:
    if random.random() < chance:
        lines.append("")
        lines.append(f"ÙØ±ÙØ´Ø© Ø£Ù…Ù†ÙŠØ©: {random_security_joke()}")
    return lines


def normalize_arabic_text(text: str) -> str:
    normalized = text.strip().lower()
    for source, target in (("Ø£", "Ø§"), ("Ø¥", "Ø§"), ("Ø¢", "Ø§"), ("Ù±", "Ø§"), ("Ù‰", "ÙŠ"), ("Ù€", "")):
        normalized = normalized.replace(source, target)
    return " ".join(normalized.split())


def contains_any(text: str, terms: tuple[str, ...]) -> bool:
    return any(term in text for term in terms)


def owner_chat_history(context: ContextTypes.DEFAULT_TYPE, user_id: int) -> list[dict[str, str]]:
    state = context.application.bot_data.setdefault("owner_chat_memory", {})
    if not isinstance(state, dict):
        state = {}
        context.application.bot_data["owner_chat_memory"] = state
    history = state.setdefault(user_id, [])
    if not isinstance(history, list):
        history = []
        state[user_id] = history
    return history


def owner_ai_mode_enabled() -> bool:
    value = os.getenv(OWNER_AI_MODE_ENV_NAME, "").strip().lower()
    return value in {"1", "true", "on", "yes"}


def build_contextual_owner_reply(raw_text: str, previous_user_text: str | None = None) -> str:
    normalized = normalize_arabic_text(raw_text)
    prev = normalize_arabic_text(previous_user_text or "")

    if contains_any(normalized, ("Ø§Ù„Ø³Ù„Ø§Ù…", "Ø§Ù‡Ù„Ø§", "Ù‡Ø§ÙŠ", "Ù…Ø±Ø­Ø¨Ø§", "ØµØ¨Ø§Ø­", "Ù…Ø³Ø§Ø¡")):
        return random.choice(OWNER_CHAT_GREETING_REPLIES)
    if contains_any(normalized, ("Ø´ÙƒØ±Ø§", "Ù…ØªØ´ÙƒØ±Ù‡", "ØªØ³Ù„Ù…ÙŠ", "ÙŠØ³Ù„Ù…Ùˆ", "thank")):
        return random.choice(OWNER_CHAT_THANKS_REPLIES)
    if contains_any(normalized, ("ØªØ¹Ø¨Ø§Ù†Ù‡", "ØªØ¹Ø¨Ø§Ù†", "Ù…Ø¶Ø§ÙŠÙ‚Ù‡", "Ù…Ø¶Ø§ÙŠÙ‚", "Ø²Ø¹Ù„Ø§Ù†Ù‡", "Ø²Ø¹Ù„Ø§Ù†", "Ø®Ø§ÙŠÙÙ‡", "Ù‚Ù„Ù‚Ø§Ù†Ù‡", "Ù…Ø­Ø¨Ø·Ù‡")):
        return random.choice(OWNER_CHAT_SUPPORT_REPLIES)
    if contains_any(normalized, ("Ø§Ø­Ø¨Ùƒ", "Ø¨Ø­Ø¨Ùƒ", "Ù„Ø·ÙŠÙÙ‡", "Ø­Ù„ÙˆÙ‡", "Ø¬Ù…ÙŠÙ„Ù‡")):
        return random.choice(OWNER_CHAT_LOVE_REPLIES)
    if "ØŸ" in raw_text or normalized.endswith("?") or contains_any(normalized, ("Ù„ÙŠØ´", "Ù„ÙŠÙ‡", "ÙƒÙŠÙ", "Ù…ØªÙ‰", "ÙÙŠÙ†", "Ø§Ø²Ø§ÙŠ", "why", "how")):
        return "Ø³Ø¤Ø§Ù„ ÙˆØ§Ø¶Ø­. Ø£Ù‚Ø¯Ø± Ø£Ø¬Ø§ÙˆØ¨Ùƒ Ø®Ø·ÙˆØ© Ø®Ø·ÙˆØ©ØŒ Ø§ÙƒØªØ¨ Ø§Ù„ØªÙØ§ØµÙŠÙ„ Ø£Ùˆ Ø§Ù„Ù‡Ø¯Ù Ø§Ù„Ù†Ù‡Ø§Ø¦ÙŠ Ø§Ù„Ø°ÙŠ ØªØ±ÙŠØ¯ Ø§Ù„ÙˆØµÙˆÙ„ Ù„Ù‡."
    if contains_any(normalized, ("Ù…Ø´ ÙØ§Ù‡Ù…", "Ù…Ùˆ ÙØ§Ù‡Ù…", "Ù…ÙÙ‡Ù…ØªØ´", "Ù…Ø´ Ù…ÙÙ‡ÙˆÙ…", "Ù…Ø´ ÙˆØ§Ø¶Ø­")):
        return "ØªÙ…Ø§Ù…ØŒ Ø®Ù„Ù‘ÙŠÙ†ÙŠ Ø£Ø¨Ø³Ù‘Ø·Ù‡Ø§: Ø§ÙƒØªØ¨ Ø§Ù„Ù†Ù‚Ø·Ø© Ø§Ù„ØªÙŠ ØªÙˆÙ‚ÙØª Ø¹Ù†Ø¯Ù‡Ø§ ÙˆØ³Ø£Ø´Ø±Ø­Ù‡Ø§ Ø¨Ø´ÙƒÙ„ Ù…Ø¨Ø§Ø´Ø±."
    if contains_any(normalized, ("Ù…Ø´ÙƒÙ„Ø©", "Ø®Ø·Ø£", "Ø§ÙŠØ±ÙˆØ±", "error", "bug")):
        return "Ø£Ø±Ø³Ù„ Ù†Øµ Ø§Ù„Ø®Ø·Ø£ ÙƒØ§Ù…Ù„Ù‹Ø§ Ø£Ùˆ ØµÙˆØ±Ø© Ù…Ù†Ù‡ + Ø¢Ø®Ø± Ø®Ø·ÙˆØ© Ø¹Ù…Ù„ØªÙ‡Ø§ Ù‚Ø¨Ù„ Ø§Ù„Ù…Ø´ÙƒÙ„Ø©ØŒ ÙˆØ³Ø£Ø­Ø¯Ø¯ Ø§Ù„Ø³Ø¨Ø¨ Ù…Ø¨Ø§Ø´Ø±Ø©."
    if contains_any(normalized, ("Ø¹Ø§ÙˆØ²", "Ø§Ø±ÙŠØ¯", "Ø§Ø¨ØºÙ‰", "Ø¹Ø§ÙŠØ²", "Ù…Ø­ØªØ§Ø¬")):
        return "Ù…ÙÙ‡ÙˆÙ…. Ø­Ø¯Ø¯ Ø§Ù„Ù…Ø·Ù„ÙˆØ¨ Ø¨Ø¯Ù‚Ø© ÙÙŠ Ø³Ø·Ø± ÙˆØ§Ø­Ø¯ØŒ ÙˆØ³Ø£Ø¹Ø·ÙŠÙƒ ØªÙ†ÙÙŠØ° Ù…Ø¨Ø§Ø´Ø± Ø¨Ø¯ÙˆÙ† ØªØ¹Ù‚ÙŠØ¯."
    if prev and contains_any(prev, ("Ù…Ø´ÙƒÙ„Ø©", "Ø®Ø·Ø£", "error")) and contains_any(normalized, ("ØªÙ…", "ØµÙ„Ø­Øª", "Ø§ØªØ­Ù„", "Ø§Ø´ØªØºÙ„")):
        return "Ù…Ù…ØªØ§Ø². Ø¬Ø±Ù‘Ø¨ Ø§Ù„Ø¢Ù† Ø§Ù„Ø³ÙŠÙ†Ø§Ø±ÙŠÙˆ ÙƒØ§Ù…Ù„ Ù…Ø±Ø© ÙˆØ§Ø­Ø¯Ø© Ù„Ù„ØªØ£ÙƒØ¯ Ø£Ù† Ø§Ù„Ù…Ø´ÙƒÙ„Ø© Ø§Ø®ØªÙØª Ù†Ù‡Ø§Ø¦ÙŠÙ‹Ø§."
    return random.choice(OWNER_CHAT_DEFAULT_REPLIES)


def _request_openai_owner_reply(
    messages: list[dict[str, str]],
    api_key: str,
    model: str,
    endpoint_url: str,
) -> str | None:
    payload = {
        "model": model,
        "messages": messages,
        "temperature": 0.6,
        "max_tokens": 220,
    }
    request = Request(
        url=endpoint_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=12) as response:
            raw = response.read().decode("utf-8")
    except (HTTPError, URLError, TimeoutError):
        return None

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None

    choices = parsed.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    message = choices[0].get("message", {})
    content = message.get("content")
    if isinstance(content, str):
        cleaned = content.strip()
        return cleaned or None
    return None


async def build_owner_chat_reply(
    raw_text: str,
    context: ContextTypes.DEFAULT_TYPE,
    user_id: int | None,
) -> str:
    if user_id is None:
        return build_contextual_owner_reply(raw_text)

    history = owner_chat_history(context, user_id)
    previous_user_text = ""
    for item in reversed(history):
        if item.get("role") == "user":
            previous_user_text = item.get("content", "")
            break

    ai_reply: str | None = None
    if owner_ai_mode_enabled():
        api_key = os.getenv(AI_API_KEY_ENV_NAME, "").strip() or os.getenv(OPENAI_API_KEY_ENV_NAME, "").strip()
        if api_key:
            model = os.getenv(OPENAI_MODEL_ENV_NAME, "").strip() or OPENAI_MODEL_FALLBACK
            endpoint_url = os.getenv(AI_CHAT_COMPLETIONS_URL_ENV_NAME, "").strip() or AI_CHAT_COMPLETIONS_URL_FALLBACK
            system_prompt = (
                "Ø£Ù†Øª Ù…Ø³Ø§Ø¹Ø¯ Ø¹Ø±Ø¨ÙŠ Ø°ÙƒÙŠ ÙˆØ¹Ù…Ù„ÙŠ. Ø±Ø¯ Ø¨Ø§Ø®ØªØµØ§Ø± ÙˆÙˆØ¶ÙˆØ­ ÙˆØ¨Ù†Ø¨Ø±Ø© Ø·Ø¨ÙŠØ¹ÙŠØ©ØŒ "
                "ÙˆØ§Ø³ØªØ®Ø¯Ù… Ø³ÙŠØ§Ù‚ Ø§Ù„Ø±Ø³Ø§Ø¦Ù„ Ø§Ù„Ø³Ø§Ø¨Ù‚Ø© Ù„Ù„Ø¥Ø¬Ø§Ø¨Ø© Ø¨Ø´ÙƒÙ„ Ù…Ø¨Ø§Ø´Ø±."
            )
            messages = [{"role": "system", "content": system_prompt}]
            for item in history[-8:]:
                role = item.get("role", "")
                content = item.get("content", "")
                if role in {"user", "assistant"} and content:
                    messages.append({"role": role, "content": content[:1200]})
            messages.append({"role": "user", "content": raw_text[:1600]})
            ai_reply = await asyncio.to_thread(_request_openai_owner_reply, messages, api_key, model, endpoint_url)

    final_reply = ai_reply or build_contextual_owner_reply(raw_text, previous_user_text)

    history.append({"role": "user", "content": raw_text[:1200]})
    history.append({"role": "assistant", "content": final_reply[:1200]})
    if len(history) > 20:
        del history[:-20]

    return final_reply


def localize_password_level(level: str) -> str:
    mapping = {
        "Weak": "Ø¶Ø¹ÙŠÙØ©",
        "Moderate": "Ù…ØªÙˆØ³Ø·Ø©",
        "Strong": "Ù‚ÙˆÙŠØ©",
        "Very strong": "Ù‚ÙˆÙŠØ© Ø¬Ø¯Ù‹Ø§",
    }
    return mapping.get(level, level)


def localize_risk_label(label: str) -> str:
    mapping = {
        "Low": "Ù…Ù†Ø®ÙØ¶",
        "Medium": "Ù…ØªÙˆØ³Ø·",
        "High": "Ù…Ø±ØªÙØ¹",
    }
    return mapping.get(label, label)


def localize_password_recommendations(items: list[str]) -> list[str]:
    return [PASSWORD_RECOMMENDATION_AR.get(item, item) for item in items]


def localize_link_reasons(items: list[str]) -> list[str]:
    return [LINK_REASON_AR.get(item, item) for item in items]


def private_chat_non_owner(update: Update, owner_id: int | None) -> bool:
    chat = update.effective_chat
    user_id = update.effective_user.id if update.effective_user else None
    return bool(chat and chat.type == "private" and owner_id is not None and not is_owner_user(user_id, owner_id))


def main_keyboard() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        keyboard=[
            [KeyboardButton("Ø§Ù„Ù‚Ø§Ø¦Ù…Ø©"), KeyboardButton("Ø§Ù„Ø£Ù„Ø¹Ø§Ø¨"), KeyboardButton("Ø¯Ø±Ø¯Ø´Ø©")],
            [KeyboardButton("ÙØ­Øµ ÙƒÙ„Ù…Ø©"), KeyboardButton("Ù„Ø¹Ø¨Ø© Ø§Ù„Ø±Ù‚Ù…"), KeyboardButton("ÙØ²ÙˆØ±Ø©")],
            [KeyboardButton("ØªØ­Ø¯ÙŠ Ù…Ø¹Ù„ÙˆÙ…Ø§Øª"), KeyboardButton("Ø®Ù…Ù† ÙƒÙ„Ù…Ø©"), KeyboardButton("Ù†Ø±Ø¯")],
            [KeyboardButton("Ø¹Ù…Ù„Ø©"), KeyboardButton("ØªØ°ÙƒÙŠØ±"), KeyboardButton("Ø¥ÙŠÙ‚Ø§Ù Ø§Ù„ØªØ°ÙƒÙŠØ±")],
            [KeyboardButton("Ù†ÙƒØªØ©"), KeyboardButton("ØªØ­Ø¯ÙŠ ÙŠÙˆÙ…ÙŠ"), KeyboardButton("ÙÙƒØ±Ø©")],
        ],
        resize_keyboard=True,
    )

def start_welcome_keyboard(bot_username: str | None) -> InlineKeyboardMarkup:
    add_to_group_url = "https://t.me"
    if bot_username:
        add_to_group_url = f"https://t.me/{bot_username}?startgroup=true"

    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("ðŸ“œ Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†", callback_data="start_rules"),
                InlineKeyboardButton("âš™ï¸ Ø§Ù„Ø£ÙˆØ§Ù…Ø±", callback_data="start_commands"),
            ],
            [
                InlineKeyboardButton("â„¹ï¸ Ø¹Ù† Ø§Ù„Ø¨ÙˆØª", callback_data="start_about"),
                InlineKeyboardButton("ðŸ†˜ Ù…Ø³Ø§Ø¹Ø¯Ø©", callback_data="start_help"),
            ],
            [InlineKeyboardButton("âž• Ø£Ø¶ÙÙ†ÙŠ Ø¥Ù„Ù‰ Ø¬Ø±ÙˆØ¨Ùƒ", url=add_to_group_url)],
        ]
    )


def format_member_profile(member: User, bio: str | None) -> str:
    username = f"@{member.username}" if member.username else "ØºÙŠØ± Ù…ØªÙˆÙØ±"
    account_kind = "Ø¨ÙˆØª" if member.is_bot else "Ù…Ø³ØªØ®Ø¯Ù…"
    language = member.language_code or "ØºÙŠØ± Ù…Ø¹Ø±ÙˆÙ"
    lines = [
        f"ðŸ‘¤ Ø§Ù„Ø§Ø³Ù…: {member.full_name}",
        f"ðŸ”– Ø§Ù„ÙŠÙˆØ²Ø±: {username}",
        f"ðŸ†” Ø§Ù„Ø¢ÙŠØ¯ÙŠ: {member.id}",
        f"ðŸ¤– Ø§Ù„Ù†ÙˆØ¹: {account_kind}",
        f"ðŸŒ Ø§Ù„Ù„ØºØ©: {language}",
    ]
    if bio:
        lines.append(f"ðŸ“ Ø§Ù„Ù†Ø¨Ø°Ø©: {bio}")
    return "\n".join(lines)


def render_welcome_message(template: str, member: User, group_name: str) -> str:
    now = datetime.now()
    username = f"@{member.username}" if member.username else "Ù„Ø§ ÙŠÙˆØ¬Ø¯"
    fields = {
        "name": member.full_name,
        "group": group_name,
        "id": member.id,
        "username": username,
        "date": now.strftime("%Y/%m/%d"),
        "time": now.strftime("%I:%M%p"),
    }
    try:
        return template.format(**fields)
    except Exception:
        return (
            "â´ WELCOME TO GROUP âµ\n\n"
            "â•â•â•â•â•â•â• ðŸ“šðŸ–¤ðŸ”¥  â•â•â•â•â•â•â•\n"
            f"ðŸ”¥ Ø¬Ø±ÙˆØ¨Ù†Ø§ Ù†ÙˆØ±Øª Ù‚Ø±Ø¨ÙˆÙ†Ø§ ÙŠØ§ {member.full_name} ðŸ”¥\n"
            f"âœ“ Ø§Ù„Ø§ÙŠØ¯ÙŠ â‡ {member.id}\n"
            f"âœ“ ÙŠÙˆØ²Ø±Ùƒ â‡ {username}\n"
            "â•â•â•â•â•â•â• ðŸ“šðŸ–¤ðŸ”¥  â•â•â•â•â•â•â•\n"
            "â´ Ù„Ø§ ØªÙ†Ø³Ù‰ Ø§Ù„Ù„Ø·Ù ÙˆØ¥Ù† Ø¶Ø§Ù‚ Ø¹Ù„ÙŠÙƒ Ø§Ù„Ø±Ø²Ù‚ âµ\n"
            f"â´ ØªØ§Ø±ÙŠØ® Ø§Ù†Ø¶Ù…Ø§Ù…Ùƒ â‡ {fields['date']} âµ\n"
            f"â´ Ø§Ù„Ø³Ø§Ø¹Ø© â‡ {fields['time']} âµ"
        )


async def send_owner_photo(chat_id: int, context: ContextTypes.DEFAULT_TYPE) -> None:
    owner_id = context.application.bot_data.get("owner_id")
    if owner_id is None:
        return

    try:
        photos = await context.bot.get_user_profile_photos(owner_id, limit=1)
        if photos.total_count == 0 or not photos.photos:
            return
        await context.bot.send_photo(
            chat_id=chat_id,
            photo=photos.photos[0][-1].file_id,
            caption="ðŸ‘¤ ØµÙˆØ±Ø© Ø§Ù„Ù…Ø§Ù„Ùƒ",
        )
    except Exception:
        logger.debug("Unable to send owner photo for welcome message.", exc_info=True)


async def welcome_new_members(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat = update.effective_chat
    if not message or not chat or not message.new_chat_members:
        return
    if chat.type not in {"group", "supergroup"}:
        return

    settings = group_settings(context, chat.id)
    ensure_group_report_jobs(context, chat.id)
    group_name = chat.title or "Ø§Ù„Ù…Ø¬Ù…ÙˆØ¹Ø©"
    joins = join_stats(context, chat.id)
    joins["total"] = int(joins.get("total", 0)) + len(message.new_chat_members)
    recent = joins.setdefault("recent", [])
    if isinstance(recent, list):
        now_ts = time.time()
        recent.extend([now_ts] * len(message.new_chat_members))
        rapid_recent = [ts for ts in recent if now_ts - ts <= RAPID_JOIN_WINDOW_SECONDS]
        recent[:] = [ts for ts in recent if now_ts - ts <= 86400 * 30]
        if bool(settings.get("rapid_join_protection", True)) and len(rapid_recent) >= RAPID_JOIN_LIMIT:
            await context.bot.send_message(
                chat_id=chat.id,
                text=f"ðŸš¨ ØªÙ†Ø¨ÙŠÙ‡: Ø§Ù†Ø¶Ù…Ø§Ù… Ø³Ø±ÙŠØ¹ ({len(rapid_recent)} Ø£Ø¹Ø¶Ø§Ø¡ Ø®Ù„Ø§Ù„ Ø¯Ù‚ÙŠÙ‚Ø©).",
            )

    for member in message.new_chat_members:
        if bool(settings.get("block_bots", True)) and member.is_bot:
            try:
                await context.bot.ban_chat_member(chat_id=chat.id, user_id=member.id)
                await context.bot.send_message(chat_id=chat.id, text=f"ðŸš« ØªÙ… Ù…Ù†Ø¹ Ø§Ù„Ø¨ÙˆØª {member.full_name} ØªÙ„Ù‚Ø§Ø¦ÙŠÙ‹Ø§.")
            except (BadRequest, Forbidden):
                await context.bot.send_message(chat_id=chat.id, text=f"ØªÙ†Ø¨ÙŠÙ‡: ØªÙ… Ø§ÙƒØªØ´Ø§Ù Ø¨ÙˆØª Ø¬Ø¯ÙŠØ¯ ({member.full_name}).")
            continue

        welcome_template = str(settings.get("welcome_message", "")).strip()
        welcome_text = render_welcome_message(welcome_template, member, group_name)
        lines = [welcome_text]
        rules_text = effective_rules_text(settings)

        rules_link = str(settings.get("rules_link", "")).strip()
        if bool(settings.get("send_rules_with_welcome", True)):
            if rules_link:
                lines.append(f"\nðŸ“œ Ø±Ø§Ø¨Ø· Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†: {rules_link}")
            else:
                lines.append("\nðŸ“œ Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†:")
                lines.append(rules_text)

        keyboard = None
        if rules_link:
            keyboard = InlineKeyboardMarkup([[InlineKeyboardButton("ðŸ“œ Ù‚Ø±Ø§Ø¡Ø© Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†", url=rules_link)]])
        else:
            keyboard = InlineKeyboardMarkup([[InlineKeyboardButton("ðŸ“œ Ù‚Ø±Ø§Ø¡Ø© Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†", callback_data="start_rules")]])

        if bool(settings.get("welcome_enabled", True)):
            await context.bot.send_message(chat_id=chat.id, text="\n".join(lines), reply_markup=keyboard)
            welcome_image_url = str(settings.get("welcome_image_url", "")).strip()
            if welcome_image_url:
                try:
                    await context.bot.send_photo(chat_id=chat.id, photo=welcome_image_url)
                except (BadRequest, Forbidden):
                    await context.bot.send_message(chat_id=chat.id, text="ØªØ¹Ø°Ø± Ø¥Ø±Ø³Ø§Ù„ ØµÙˆØ±Ø© Ø§Ù„ØªØ±Ø­ÙŠØ¨. ØªØ£ÙƒØ¯ Ù…Ù† Ø±Ø§Ø¨Ø· Ø§Ù„ØµÙˆØ±Ø©.")

        if bool(settings.get("notify_admin_on_join", True)):
            admin_tags = await admin_mentions(context, chat.id)
            if admin_tags:
                await context.bot.send_message(
                    chat_id=chat.id,
                    text=f"ðŸ”” ØªÙ†Ø¨ÙŠÙ‡ Ø¥Ø¯Ø§Ø±ÙŠ: Ø¯Ø®Ù„ Ø¹Ø¶Ùˆ Ø¬Ø¯ÙŠØ¯ {member.full_name}\n{admin_tags}",
                )

        if bool(settings.get("captcha_enabled", True)):
            if bool(settings.get("restrict_new_member", True)):
                try:
                    await context.bot.restrict_chat_member(
                        chat_id=chat.id,
                        user_id=member.id,
                        permissions=MUTED_CHAT_PERMISSIONS,
                    )
                except (BadRequest, Forbidden):
                    pass

            left = secrets.randbelow(9) + 1
            right = secrets.randbelow(9) + 1
            captcha_challenges(context, chat.id)[member.id] = {
                "answer": left + right,
                "expires_at": time.time() + CAPTCHA_TIMEOUT_SECONDS,
            }
            await context.bot.send_message(
                chat_id=chat.id,
                text=(
                    f"ðŸ§© {member.full_name} Ù„Ù„ØªØ­Ù‚Ù‚ Ø§ÙƒØªØ¨:\n"
                    f"ØªØ­Ù‚Ù‚ {left + right}\n"
                    f"Ø£Ùˆ Ø­Ù„ Ø§Ù„Ø³Ø¤Ø§Ù„: {left} + {right} = ØŸ\n"
                    f"Ù…Ù‡Ù„Ø© Ø§Ù„ØªØ­Ù‚Ù‚: {CAPTCHA_TIMEOUT_SECONDS} Ø«Ø§Ù†ÙŠØ©."
                ),
            )

    # No extra owner photo here to keep the welcome style focused and clean.


async def farewell_member(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat = update.effective_chat
    if not message or not chat or not message.left_chat_member:
        return
    if chat.type not in {"group", "supergroup"}:
        return

    settings = group_settings(context, chat.id)
    if not bool(settings.get("farewell_enabled", True)):
        return
    left_user = message.left_chat_member
    await context.bot.send_message(chat_id=chat.id, text=f"ðŸ‘‹ ÙˆØ¯Ø§Ø¹Ù‹Ø§ {left_user.full_name}ØŒ Ù†ØªÙ…Ù†Ù‰ Ù„Ùƒ ÙƒÙ„ Ø®ÙŠØ±.")


async def send_start_welcome(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    if not message:
        return
    await message.reply_text(
        START_WELCOME_TEXT,
        reply_markup=start_welcome_keyboard(context.bot.username),
    )


async def start_menu_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query:
        return

    data = query.data or ""
    text = START_MENU_ACTIONS.get(data, "")
    if data == "start_commands":
        text = moderation_commands_text()
    if data == "start_rules" and query.message and query.message.chat and query.message.chat.type in {"group", "supergroup"}:
        settings = group_settings(context, query.message.chat.id)
        text = effective_rules_text(settings)
    await query.answer()
    if not text:
        return
    if query.message and query.message.text == text:
        return

    await query.edit_message_text(
        text=text,
        reply_markup=start_welcome_keyboard(context.bot.username),
    )




def get_security_checklist() -> str:
    return (
        "Ù‚Ø§Ø¦Ù…Ø© Ø§Ù„Ø£Ù…Ø§Ù† Ø§Ù„Ø³Ø±ÙŠØ¹Ø©:\n"
        "1. ÙØ¹Ù‘Ù„ÙŠ Ø§Ù„ØªØ­Ù‚Ù‚ Ø¨Ø®Ø·ÙˆØªÙŠÙ† Ø¹Ø¨Ø± ØªØ·Ø¨ÙŠÙ‚ Ù…ÙˆØ«ÙˆÙ‚.\n"
        "2. Ø§Ø³ØªØ®Ø¯Ù…ÙŠ ÙƒÙ„Ù…Ø© Ù…Ø±ÙˆØ± Ù…Ø®ØªÙ„ÙØ© Ù„ÙƒÙ„ Ø­Ø³Ø§Ø¨.\n"
        "3. ÙØ¹Ù‘Ù„ÙŠ ØªÙ†Ø¨ÙŠÙ‡Ø§Øª ØªØ³Ø¬ÙŠÙ„ Ø§Ù„Ø¯Ø®ÙˆÙ„ ÙˆØ±Ø§Ø¬Ø¹ÙŠ Ø§Ù„Ø¬Ù„Ø³Ø§Øª Ø´Ù‡Ø±ÙŠÙ‹Ø§.\n"
        "4. Ø§Ø­Ø°ÙÙŠ ÙˆØ³Ø§Ø¦Ù„ Ø§Ù„Ø§Ø³ØªØ±Ø¯Ø§Ø¯ Ø§Ù„Ù‚Ø¯ÙŠÙ…Ø©.\n"
        "5. Ø­Ø¯Ù‘Ø«ÙŠ Ø§Ù„Ù‡Ø§ØªÙ ÙˆØ§Ù„Ù…ØªØµÙØ­ Ø¨Ø§Ø³ØªÙ…Ø±Ø§Ø±.\n"
        "6. Ø§Ø­ØªÙØ¸ÙŠ Ø¨Ø±Ù…ÙˆØ² Ø§Ù„Ø§Ø³ØªØ±Ø¯Ø§Ø¯ ÙÙŠ Ù…ÙƒØ§Ù† Ø¢Ù…Ù† Ø®Ø§Ø±Ø¬ Ø§Ù„Ø¥Ù†ØªØ±Ù†Øª.\n"
        "7. Ù„Ø§ ØªØ´Ø§Ø±ÙƒÙŠ Ø±Ù…Ø² OTP Ø£Ùˆ Ø±ÙˆØ§Ø¨Ø· Ø§Ù„Ø§Ø³ØªØ±Ø¯Ø§Ø¯ Ù…Ø¹ Ø£ÙŠ Ø´Ø®Øµ.\n"
        "8. Ø±Ø§Ø¬Ø¹ÙŠ Ø§Ø³Ù… Ø§Ù„Ù†Ø·Ø§Ù‚ Ù‚Ø¨Ù„ ØªØ³Ø¬ÙŠÙ„ Ø§Ù„Ø¯Ø®ÙˆÙ„."
    )


def get_games_menu_text() -> str:
    return (
        "Ø§Ù„Ø£Ù„Ø¹Ø§Ø¨:\n"
        "â€¢ ÙØ²ÙˆØ±Ø©\n"
        "â€¢ Ù„Ø¹Ø¨Ø© Ø§Ù„Ø±Ù‚Ù…\n"
        "â€¢ ØªØ­Ø¯ÙŠ Ù…Ø¹Ù„ÙˆÙ…Ø§Øª + Ø¬ÙˆØ§Ø¨\n"
        "â€¢ Ø®Ù…Ù† ÙƒÙ„Ù…Ø© + Ø­Ù„ ÙƒÙ„Ù…Ø©\n"
        "â€¢ Ø­Ø¬Ø±/ÙˆØ±Ù‚Ø©/Ù…Ù‚Øµ\n"
        "â€¢ Ù†Ø±Ø¯ / Ø¹Ù…Ù„Ø©\n"
        "â€¢ ØªØ­Ø¯ÙŠ ÙŠÙˆÙ…ÙŠ / ÙÙƒØ±Ø©"
    )


def get_text_command_help() -> str:
    return (
        "Ø£ÙˆØ§Ù…Ø± Ù…Ø®ØªØµØ±Ø©:\n"
        "â€¢ Ø§Ù„Ø£Ù„Ø¹Ø§Ø¨\n"
        "â€¢ Ø¯Ø±Ø¯Ø´Ø©\n"
        "â€¢ ÙØ­Øµ ÙƒÙ„Ù…Ø© <Ù†Ù…ÙˆØ°Ø¬>\n"
        "â€¢ ØªØ°ÙƒÙŠØ± <Ø³Ø§Ø¹Ø§Øª>\n"
        "â€¢ Ù†ÙƒØªØ©"
    )


async def reply(update: Update, text: str, *, with_keyboard: bool = False) -> None:
    if update.effective_message:
        kwargs = {"reply_markup": main_keyboard()} if with_keyboard else {}
        await update.effective_message.reply_text(text, **kwargs)


async def reject_non_owner_private(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    owner_id = context.application.bot_data.get("owner_id")
    if private_chat_non_owner(update, owner_id):
        await reply(update, NON_OWNER_PRIVATE_MESSAGE)
        return True
    return False


def command_help_text() -> str:
    return (
        "Ø¨ÙˆØª Ù…Ø±Ø­ ÙˆÙ…Ù†Ø¸Ù… âœ¨\n\n"
        f"{MAIN_MENU_TEXT}\n\n"
        f"{get_text_command_help()}\n\n"
        "Ù„Ù„Ù…Ø§Ù„Ùƒ: Ù…Ø±Ø§Ù… <Ø±Ø³Ø§Ù„ØªÙƒ>"
    )


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await send_start_welcome(update, context)


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await start(update, context)


async def checklist(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    await reply(update, get_security_checklist())


async def password(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not context.args:
        await reply(
            update,
            "Ø§Ù„Ø§Ø³ØªØ®Ø¯Ø§Ù…: /password <Ù†Ù…ÙˆØ°Ø¬_ÙƒÙ„Ù…Ø©_Ù…Ø±ÙˆØ±>\n"
            "Ù„Ø§ ØªØ±Ø³Ù„ÙŠ ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ø§Ù„Ø­Ù‚ÙŠÙ‚ÙŠØ© ÙÙŠ ØªÙŠÙ„ÙŠØ¬Ø±Ø§Ù…. Ø§Ø³ØªØ®Ø¯Ù…ÙŠ Ù†Ù…ÙˆØ°Ø¬Ù‹Ø§ Ù…Ø´Ø§Ø¨Ù‡Ù‹Ø§ ÙÙ‚Ø·.",
        )
        return

    candidate = " ".join(context.args).strip()
    if len(candidate) > MAX_PASSWORD_SAMPLE_LENGTH:
        await reply(update, f"Ø§Ù„Ù†Ù…ÙˆØ°Ø¬ Ø·ÙˆÙŠÙ„ Ø¬Ø¯Ù‹Ø§. Ø§Ù„Ø­Ø¯ Ø§Ù„Ø£Ù‚ØµÙ‰ {MAX_PASSWORD_SAMPLE_LENGTH} Ø­Ø±ÙÙ‹Ø§.")
        return

    level, score, max_score, recommendations = evaluate_password_strength(candidate)
    recommendations = localize_password_recommendations(recommendations)

    lines = [f"Ø§Ù„Ù‚ÙˆØ©: {localize_password_level(level)}", f"Ø§Ù„ØªÙ‚ÙŠÙŠÙ…: {score}/{max_score}"]
    if recommendations:
        lines.append("Ù„ØªØ­Ø³ÙŠÙ†Ù‡Ø§:")
        lines.extend(f"- {item}" for item in recommendations)
    else:
        lines.append("Ù„Ø§ ØªÙˆØ¬Ø¯ Ù†Ù‚Ø§Ø· Ø¶Ø¹Ù ÙˆØ§Ø¶Ø­Ø©.")

    await reply(update, "\n".join(maybe_add_joke(lines)))


async def phishing(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not context.args:
        await reply(update, "Ø§Ù„Ø§Ø³ØªØ®Ø¯Ø§Ù…: /phishing <url>")
        return

    url = " ".join(context.args).strip()
    label, score, reasons = evaluate_link_risk(url)
    reasons = localize_link_reasons(reasons)

    lines = [f"Ù…Ø³ØªÙˆÙ‰ Ø§Ù„Ø®Ø·ÙˆØ±Ø©: {localize_risk_label(label)} ({score} Ù†Ù‚Ø·Ø©)"]
    if reasons:
        lines.append("Ø§Ù„Ø¥Ø´Ø§Ø±Ø§Øª Ø§Ù„Ù…ÙƒØªØ´ÙØ©:")
        lines.extend(f"- {reason}" for reason in reasons)
    else:
        lines.append("Ù„Ø§ ØªÙˆØ¬Ø¯ Ø¥Ø´Ø§Ø±Ø§Øª ÙˆØ§Ø¶Ø­Ø©ØŒ Ù„ÙƒÙ† ØªØ­Ù‚Ù‚ÙŠ Ù…Ù† Ø§Ù„Ù…Ø±Ø³Ù„ Ù‚Ø¨Ù„ Ø£ÙŠ Ø®Ø·ÙˆØ©.")
    lines.append("Ù„Ø§ ØªØ¯Ø®Ù„ÙŠ Ø¨ÙŠØ§Ù†Ø§ØªÙƒ ÙÙŠ Ø±ÙˆØ§Ø¨Ø· ÙˆØµÙ„Øª Ø¨Ø±Ø³Ø§Ø¦Ù„ ØºÙŠØ± Ù…ØªÙˆÙ‚Ø¹Ø©.")

    await reply(update, "\n".join(maybe_add_joke(lines)))


async def passphrase(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    words = PASSPHRASE_DEFAULT_WORDS
    if context.args:
        try:
            words = int(context.args[0])
        except ValueError:
            await reply(
                update,
                f"Ø¹Ø¯Ø¯ Ø§Ù„ÙƒÙ„Ù…Ø§Øª ÙŠØ¬Ø¨ Ø£Ù† ÙŠÙƒÙˆÙ† Ø±Ù‚Ù…Ù‹Ø§ ØµØ­ÙŠØ­Ù‹Ø§ Ø¨ÙŠÙ† {PASSPHRASE_MIN_WORDS} Ùˆ{PASSPHRASE_MAX_WORDS}.",
            )
            return

    if words < PASSPHRASE_MIN_WORDS or words > PASSPHRASE_MAX_WORDS:
        await reply(update, f"Ø§Ø®ØªØ§Ø±ÙŠ Ø¹Ø¯Ø¯ ÙƒÙ„Ù…Ø§Øª Ø¨ÙŠÙ† {PASSPHRASE_MIN_WORDS} Ùˆ{PASSPHRASE_MAX_WORDS}.")
        return

    generated = generate_passphrase(words)
    lines = [
        "Ø¹Ø¨Ø§Ø±Ø© Ù…Ø±ÙˆØ± Ù…Ù‚ØªØ±Ø­Ø©:",
        generated,
        "",
        "Ø§Ø­ÙØ¸ÙŠÙ‡Ø§ ÙÙŠ Ù…Ø¯ÙŠØ± ÙƒÙ„Ù…Ø§Øª Ù…Ø±ÙˆØ±ØŒ ÙˆØªØ¬Ù†Ø¨ÙŠ Ø¥Ø¹Ø§Ø¯Ø© Ø§Ø³ØªØ®Ø¯Ø§Ù…Ù‡Ø§ Ø¨ÙŠÙ† Ø§Ù„Ø­Ø³Ø§Ø¨Ø§Øª.",
    ]
    await reply(update, "\n".join(maybe_add_joke(lines, chance=0.2)))


async def tip(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    tip_text = random.choice(SECURITY_TIPS)
    await reply(update, f"Ù†ØµÙŠØ­Ø© Ø£Ù…Ø§Ù†: {tip_text}")


async def joke(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    await reply(update, f"ÙØ±ÙØ´Ø©: {random_security_joke()}")


async def lockdown(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    await reply(
        update,
        "Ø®Ø·ÙˆØ§Øª Ø·ÙˆØ§Ø±Ø¦ ØªØ£Ù…ÙŠÙ† Ø§Ù„Ø­Ø³Ø§Ø¨:\n"
        "1. ØºÙŠÙ‘Ø±ÙŠ ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ù…Ù† Ø¬Ù‡Ø§Ø² Ù…ÙˆØ«ÙˆÙ‚.\n"
        "2. Ø£ÙˆÙ‚ÙÙŠ ÙƒÙ„ Ø§Ù„Ø¬Ù„Ø³Ø§Øª ÙˆØ§Ù„Ø£Ø¬Ù‡Ø²Ø© ØºÙŠØ± Ø§Ù„Ù…Ø¹Ø±ÙˆÙØ©.\n"
        "3. ÙØ¹Ù‘Ù„ÙŠ Ø£Ùˆ Ø£Ø¹ÙŠØ¯ÙŠ Ø¶Ø¨Ø· Ø§Ù„ØªØ­Ù‚Ù‚ Ø¨Ø®Ø·ÙˆØªÙŠÙ† ÙÙˆØ±Ù‹Ø§.\n"
        "4. Ø±Ø§Ø¬Ø¹ÙŠ Ø§Ù„Ø£Ø­Ø¯Ø§Ø« Ø§Ù„Ø£Ù…Ù†ÙŠØ© ÙˆØµÙ„Ø§Ø­ÙŠØ§Øª Ø§Ù„ØªØ·Ø¨ÙŠÙ‚Ø§Øª.\n"
        "5. Ù†Ø¨Ù‡ÙŠ Ø¬Ù‡Ø§Øª Ø§Ù„Ø§ØªØµØ§Ù„ Ø¥Ø°Ø§ ØªÙ… Ø¥Ø±Ø³Ø§Ù„ Ø±Ø³Ø§Ø¦Ù„ ØºØ±ÙŠØ¨Ø© Ù…Ù† Ø­Ø³Ø§Ø¨Ùƒ.\n"
        "6. Ø§Ø­ØªÙØ¸ÙŠ Ø¨Ø§Ù„Ø£Ø¯Ù„Ø© (Ù„Ù‚Ø·Ø§Øª Ø´Ø§Ø´Ø©/Ø³Ø¬Ù„Ø§Øª) Ù„Ù„Ø¯Ø¹Ù… Ø§Ù„ÙÙ†ÙŠ.",
    )


async def reminder_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    job = context.job
    if job is None:
        return

    lines = [
        "ØªØ°ÙƒÙŠØ± Ø£Ù…Ù†ÙŠ: Ø±Ø§Ø¬Ø¹ÙŠ Ø§Ù„Ø¬Ù„Ø³Ø§Øª Ø§Ù„Ù†Ø´Ø·Ø© ÙˆØ¥Ø¹Ø¯Ø§Ø¯Ø§Øª Ø§Ù„Ø§Ø³ØªØ±Ø¯Ø§Ø¯ ÙˆØªØ£ÙƒØ¯ÙŠ Ù…Ù† ØªÙØ¹ÙŠÙ„ Ø§Ù„ØªØ­Ù‚Ù‚ Ø¨Ø®Ø·ÙˆØªÙŠÙ†."
    ]
    maybe_add_joke(lines, chance=0.15)
    await context.bot.send_message(chat_id=job.chat_id, text="\n".join(lines))


def remove_job_if_exists(name: str, context: ContextTypes.DEFAULT_TYPE) -> bool:
    current_jobs = context.job_queue.get_jobs_by_name(name) if context.job_queue else []
    if not current_jobs:
        return False
    for job in current_jobs:
        job.schedule_removal()
    return True


async def configure_reminder(update: Update, context: ContextTypes.DEFAULT_TYPE, hours_text: str) -> None:
    if not update.effective_chat:
        return

    try:
        hours = float(hours_text)
    except ValueError:
        await reply(update, "Ø¹Ø¯Ø¯ Ø§Ù„Ø³Ø§Ø¹Ø§Øª ÙŠØ¬Ø¨ Ø£Ù† ÙŠÙƒÙˆÙ† Ø±Ù‚Ù…Ù‹Ø§. Ù…Ø«Ø§Ù„: /remind 24")
        return

    if hours < 1 or hours > 168:
        await reply(update, "Ø§Ø®ØªØ§Ø±ÙŠ Ù‚ÙŠÙ…Ø© Ø¨ÙŠÙ† 1 Ùˆ168 Ø³Ø§Ø¹Ø©.")
        return

    chat_id = update.effective_chat.id
    job_name = str(chat_id)
    remove_job_if_exists(job_name, context)

    interval_seconds = int(hours * 3600)
    context.job_queue.run_repeating(
        reminder_job,
        interval=interval_seconds,
        first=interval_seconds,
        chat_id=chat_id,
        name=job_name,
    )

    await reply(update, f"ØªÙ… Ø¶Ø¨Ø· ØªØ°ÙƒÙŠØ± ÙƒÙ„ {hours:g} Ø³Ø§Ø¹Ø©.")


async def remind(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    if context.job_queue is None:
        await reply(
            update,
            "Ø®Ø¯Ù…Ø© Ø§Ù„ØªØ°ÙƒÙŠØ± ØºÙŠØ± Ù…ØªØ§Ø­Ø©. Ø«Ø¨ØªÙŠ python-telegram-bot Ù…Ø¹ job-queue extras.",
        )
        return

    if not context.args:
        await reply(update, "Ø§Ù„Ø§Ø³ØªØ®Ø¯Ø§Ù…: /remind <hours>")
        return

    await configure_reminder(update, context, context.args[0])


async def stop_remind(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    job_removed = remove_job_if_exists(str(update.effective_chat.id), context)
    if job_removed:
        await reply(update, "ØªÙ… Ø¥ÙŠÙ‚Ø§Ù Ø§Ù„ØªØ°ÙƒÙŠØ±Ø§Øª Ø§Ù„Ø£Ù…Ù†ÙŠØ©.")
    else:
        await reply(update, "Ù„Ø§ ÙŠÙˆØ¬Ø¯ ØªØ°ÙƒÙŠØ± Ù†Ø´Ø· Ø­Ø§Ù„ÙŠÙ‹Ø§.")


def riddle_state(context: ContextTypes.DEFAULT_TYPE) -> dict[int, set[str]]:
    state = context.application.bot_data.setdefault("riddle_state", {})
    return state if isinstance(state, dict) else {}


def number_game_state(context: ContextTypes.DEFAULT_TYPE) -> dict[int, dict[str, int]]:
    state = context.application.bot_data.setdefault("number_game_state", {})
    return state if isinstance(state, dict) else {}


def quiz_state(context: ContextTypes.DEFAULT_TYPE) -> dict[int, set[str]]:
    state = context.application.bot_data.setdefault("quiz_state", {})
    return state if isinstance(state, dict) else {}


def word_game_state(context: ContextTypes.DEFAULT_TYPE) -> dict[int, set[str]]:
    state = context.application.bot_data.setdefault("word_game_state", {})
    return state if isinstance(state, dict) else {}


def moderation_state(context: ContextTypes.DEFAULT_TYPE) -> dict[str, object]:
    state = context.application.bot_data.setdefault("moderation_state", {})
    return state if isinstance(state, dict) else {}


def default_group_settings() -> dict[str, object]:
    return {
        "lock_chat": False,
        "lock_links": False,
        "lock_photos": False,
        "lock_videos": False,
        "lock_stickers": False,
        "lock_animations": False,
        "anti_spam": True,
        "anti_links": True,
        "anti_bad_words": True,
        "blocked_words": set(BAD_WORDS_DEFAULT),
        "anti_duplicates": True,
        "anti_long_messages": True,
        "max_message_length": MAX_MESSAGE_LENGTH_DEFAULT,
        "block_group_invites": True,
        "auto_restrict_on_violation": True,
        "welcome_enabled": True,
        "welcome_message": (
            "â´ WELCOME TO GROUP âµ\n\n"
            "â•â•â•â•â•â•â• ðŸ“šðŸ–¤ðŸ”¥  â•â•â•â•â•â•â•\n"
            "ðŸ”¥ Ø¬Ø±ÙˆØ¨Ù†Ø§ Ù†ÙˆØ±Øª Ù‚Ø±Ø¨ÙˆÙ†Ø§ ÙŠØ§ {name} ðŸ”¥\n"
            "âœ“ Ø§Ù„Ø§ÙŠØ¯ÙŠ â‡ {id}\n"
            "âœ“ ÙŠÙˆØ²Ø±Ùƒ â‡ {username}\n"
            "â•â•â•â•â•â•â• ðŸ“šðŸ–¤ðŸ”¥  â•â•â•â•â•â•â•\n"
            "â´ Ù„Ø§ ØªÙ†Ø³Ù‰ Ø§Ù„Ù„Ø·Ù ÙˆØ¥Ù† Ø¶Ø§Ù‚ Ø¹Ù„ÙŠÙƒ Ø§Ù„Ø±Ø²Ù‚ âµ\n"
            "â´ ØªØ§Ø±ÙŠØ® Ø§Ù†Ø¶Ù…Ø§Ù…Ùƒ â‡ {date} âµ\n"
            "â´ Ø§Ù„Ø³Ø§Ø¹Ø© â‡ {time} âµ"
        ),
        "welcome_image_url": WELCOME_IMAGE_URL_FALLBACK,
        "rules_text": RULES_TEXT,
        "rules_link": "",
        "send_rules_with_welcome": False,
        "auto_pin_rules": True,
        "auto_pin_announcements": True,
        "auto_mention_help": True,
        "daily_report_enabled": True,
        "weekly_report_enabled": True,
        "notify_admin_on_join": True,
        "farewell_enabled": True,
        "captcha_enabled": True,
        "restrict_new_member": True,
        "block_bots": True,
        "rapid_join_protection": True,
    }


def group_settings(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[str, object]:
    state = moderation_state(context).setdefault("settings", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["settings"] = state
    settings = state.setdefault(chat_id, default_group_settings())
    if not isinstance(settings, dict):
        settings = default_group_settings()
        state[chat_id] = settings
    defaults = default_group_settings()
    for key, value in defaults.items():
        settings.setdefault(key, value)
    return settings


def warning_counters(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[int, int]:
    state = moderation_state(context).setdefault("warnings", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["warnings"] = state
    chat_state = state.setdefault(chat_id, {})
    if not isinstance(chat_state, dict):
        chat_state = {}
        state[chat_id] = chat_state
    return chat_state


def warning_log(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> list[str]:
    state = moderation_state(context).setdefault("warning_log", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["warning_log"] = state
    chat_log = state.setdefault(chat_id, [])
    if not isinstance(chat_log, list):
        chat_log = []
        state[chat_id] = chat_log
    return chat_log


def message_stats(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[str, object]:
    state = moderation_state(context).setdefault("message_stats", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["message_stats"] = state
    chat_stats = state.setdefault(
        chat_id,
        {
            "total_messages": 0,
            "deleted_messages": 0,
            "user_messages": {},
            "user_names": {},
            "timeline": [],
            "links_timeline": [],
            "violations_timeline": [],
            "user_timeline": [],
        },
    )
    if not isinstance(chat_stats, dict):
        chat_stats = {
            "total_messages": 0,
            "deleted_messages": 0,
            "user_messages": {},
            "user_names": {},
            "timeline": [],
            "links_timeline": [],
            "violations_timeline": [],
            "user_timeline": [],
        }
        state[chat_id] = chat_stats

    chat_stats.setdefault("user_messages", {})
    chat_stats.setdefault("user_names", {})
    chat_stats.setdefault("timeline", [])
    chat_stats.setdefault("links_timeline", [])
    chat_stats.setdefault("violations_timeline", [])
    chat_stats.setdefault("user_timeline", [])
    return chat_stats


def recent_message_times(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[int, list[float]]:
    state = moderation_state(context).setdefault("recent_message_times", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["recent_message_times"] = state
    chat_state = state.setdefault(chat_id, {})
    if not isinstance(chat_state, dict):
        chat_state = {}
        state[chat_id] = chat_state
    return chat_state


def recent_text_by_user(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[int, list[tuple[str, float]]]:
    state = moderation_state(context).setdefault("recent_text_by_user", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["recent_text_by_user"] = state
    chat_state = state.setdefault(chat_id, {})
    if not isinstance(chat_state, dict):
        chat_state = {}
        state[chat_id] = chat_state
    return chat_state


def tracked_message_ids(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[int, list[int]]:
    state = moderation_state(context).setdefault("tracked_message_ids", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["tracked_message_ids"] = state
    chat_state = state.setdefault(chat_id, {})
    if not isinstance(chat_state, dict):
        chat_state = {}
        state[chat_id] = chat_state
    return chat_state


def skip_text_router_message_ids(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> set[int]:
    state = moderation_state(context).setdefault("skip_router", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["skip_router"] = state
    chat_state = state.setdefault(chat_id, set())
    if not isinstance(chat_state, set):
        chat_state = set()
        state[chat_id] = chat_state
    return chat_state


def help_mentions_state(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[int, float]:
    state = moderation_state(context).setdefault("help_mentions", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["help_mentions"] = state
    chat_state = state.setdefault(chat_id, {})
    if not isinstance(chat_state, dict):
        chat_state = {}
        state[chat_id] = chat_state
    return chat_state


def captcha_challenges(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[int, dict[str, float | int]]:
    state = moderation_state(context).setdefault("captcha", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["captcha"] = state
    chat_state = state.setdefault(chat_id, {})
    if not isinstance(chat_state, dict):
        chat_state = {}
        state[chat_id] = chat_state
    return chat_state


def join_stats(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[str, object]:
    state = moderation_state(context).setdefault("join_stats", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["join_stats"] = state
    chat_state = state.setdefault(chat_id, {"total": 0, "recent": []})
    if not isinstance(chat_state, dict):
        chat_state = {"total": 0, "recent": []}
        state[chat_id] = chat_state
    return chat_state


def score_board(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> dict[int, int]:
    state = moderation_state(context).setdefault("scores", {})
    if not isinstance(state, dict):
        state = {}
        moderation_state(context)["scores"] = state
    chat_scores = state.setdefault(chat_id, {})
    if not isinstance(chat_scores, dict):
        chat_scores = {}
        state[chat_id] = chat_scores
    return chat_scores


def add_score(context: ContextTypes.DEFAULT_TYPE, chat_id: int, user_id: int, points: int = 1) -> None:
    board = score_board(context, chat_id)
    board[user_id] = int(board.get(user_id, 0)) + points


def record_group_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not message or not chat or not user:
        return
    if chat.type not in {"group", "supergroup"}:
        return

    chat_stats = message_stats(context, chat.id)
    chat_stats["total_messages"] = int(chat_stats.get("total_messages", 0)) + 1

    user_messages = chat_stats.setdefault("user_messages", {})
    if isinstance(user_messages, dict):
        user_messages[user.id] = int(user_messages.get(user.id, 0)) + 1

    user_names = chat_stats.setdefault("user_names", {})
    if isinstance(user_names, dict):
        user_names[user.id] = user.full_name

    timeline = chat_stats.setdefault("timeline", [])
    if isinstance(timeline, list):
        now_ts = time.time()
        timeline.append(now_ts)
        if len(timeline) > MAX_EVENT_TIMELINE:
            del timeline[:-MAX_EVENT_TIMELINE]

    user_timeline = chat_stats.setdefault("user_timeline", [])
    if isinstance(user_timeline, list):
        user_timeline.append((user.id, time.time()))
        if len(user_timeline) > MAX_USER_TIMELINE:
            del user_timeline[:-MAX_USER_TIMELINE]

    text = extract_message_text(message.text, message.caption)
    if text and URL_REGEX.search(text):
        links_timeline = chat_stats.setdefault("links_timeline", [])
        if isinstance(links_timeline, list):
            links_timeline.append(time.time())
            if len(links_timeline) > MAX_EVENT_TIMELINE:
                del links_timeline[:-MAX_EVENT_TIMELINE]

    tracked = tracked_message_ids(context, chat.id).setdefault(user.id, [])
    tracked.append(message.message_id)
    if len(tracked) > 250:
        del tracked[:-250]


def record_deleted_message(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> None:
    chat_stats = message_stats(context, chat_id)
    chat_stats["deleted_messages"] = int(chat_stats.get("deleted_messages", 0)) + 1


def record_violation_event(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    user_id: int,
    reason: str,
) -> None:
    chat_stats = message_stats(context, chat_id)
    timeline = chat_stats.setdefault("violations_timeline", [])
    if not isinstance(timeline, list):
        timeline = []
        chat_stats["violations_timeline"] = timeline
    timeline.append((time.time(), user_id, reason))
    if len(timeline) > MAX_EVENT_TIMELINE:
        del timeline[:-MAX_EVENT_TIMELINE]


async def is_admin_user(context: ContextTypes.DEFAULT_TYPE, chat_id: int, user_id: int) -> bool:
    try:
        member = await context.bot.get_chat_member(chat_id, user_id)
    except (BadRequest, Forbidden):
        return False
    return member.status in ADMIN_STATUSES


async def ensure_group_admin(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    chat = update.effective_chat
    user = update.effective_user
    if not chat or not user or chat.type not in {"group", "supergroup"}:
        await reply(update, "Ù‡Ø°Ø§ Ø§Ù„Ø£Ù…Ø± ÙŠØ¹Ù…Ù„ Ø¯Ø§Ø®Ù„ Ø§Ù„Ø¬Ø±ÙˆØ¨Ø§Øª ÙÙ‚Ø·.")
        return False
    if not await is_admin_user(context, chat.id, user.id):
        await reply(update, "Ù‡Ø°Ø§ Ø§Ù„Ø£Ù…Ø± Ù…ØªØ§Ø­ Ù„Ù„Ù…Ø´Ø±ÙÙŠÙ† ÙÙ‚Ø·.")
        return False
    return True


def extract_message_text(message_text: str | None, caption: str | None) -> str:
    if message_text and message_text.strip():
        return message_text.strip()
    if caption and caption.strip():
        return caption.strip()
    return ""


def command_key_from_text(text: str) -> tuple[str, str]:
    stripped = text.strip()
    if not stripped:
        return "", ""
    parts = stripped.split(maxsplit=1)
    first = parts[0]
    args = parts[1] if len(parts) > 1 else ""
    if first.startswith("/"):
        first = first[1:]
    first = first.split("@", 1)[0]
    normalized = normalize_arabic_text(first.replace("_", " "))
    return normalized, args


def looks_like_ascii_command(text: str) -> bool:
    first = text.strip().split(maxsplit=1)[0] if text.strip() else ""
    return bool(re.fullmatch(r"/[A-Za-z0-9_]+(?:@[A-Za-z0-9_]+)?", first))


async def resolve_target_user(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    args_text: str,
) -> tuple[User | None, str]:
    message = update.effective_message
    chat = update.effective_chat
    if not message or not chat:
        return None, args_text

    if message.reply_to_message and message.reply_to_message.from_user:
        return message.reply_to_message.from_user, args_text.strip()

    args = args_text.split()
    if not args:
        return None, ""

    first = args[0]
    remainder = " ".join(args[1:]).strip()
    try:
        target_id = int(first)
    except ValueError:
        return None, args_text.strip()

    try:
        member = await context.bot.get_chat_member(chat.id, target_id)
        return member.user, remainder
    except (BadRequest, Forbidden):
        return None, args_text.strip()


async def safe_delete_message(context: ContextTypes.DEFAULT_TYPE, chat_id: int, message_id: int) -> bool:
    try:
        await context.bot.delete_message(chat_id=chat_id, message_id=message_id)
        return True
    except (BadRequest, Forbidden):
        return False


def add_warning_entry(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    target: User,
    reason: str,
    issuer_name: str,
) -> int:
    warnings = warning_counters(context, chat_id)
    warnings[target.id] = int(warnings.get(target.id, 0)) + 1
    count = warnings[target.id]
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] {target.full_name} ({target.id}) | Ø§Ù„Ø³Ø¨Ø¨: {reason} | Ø¨ÙˆØ§Ø³Ø·Ø©: {issuer_name} | Ø§Ù„Ø¹Ø¯Ø¯: {count}"
    history = warning_log(context, chat_id)
    history.append(log_entry)
    if len(history) > 200:
        del history[:-200]
    return count


async def admin_mentions(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> str:
    try:
        admins = await context.bot.get_chat_administrators(chat_id)
    except (BadRequest, Forbidden):
        return ""
    tags = [f"@{member.user.username}" for member in admins if member.user.username]
    return " ".join(tags[:6])


async def issue_warning(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    target: User,
    reason: str,
    *,
    automatic: bool = False,
) -> int:
    chat = update.effective_chat
    sender = update.effective_user
    if not chat:
        return 0
    issuer = "Ø§Ù„Ù†Ø¸Ø§Ù… Ø§Ù„ØªÙ„Ù‚Ø§Ø¦ÙŠ" if automatic else (sender.full_name if sender else "Ù…Ø´Ø±Ù")
    count = add_warning_entry(context, chat.id, target, reason, issuer)
    record_violation_event(context, chat.id, target.id, reason)

    reason_line = f"âš ï¸ ØªØ­Ø°ÙŠØ± Ù„Ù€ {target.full_name}\nØ§Ù„Ø³Ø¨Ø¨: {reason}\nØ¹Ø¯Ø¯ Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª: {count}/{WARN_LIMIT}"
    await context.bot.send_message(chat_id=chat.id, text=reason_line)

    admin_tag_line = await admin_mentions(context, chat.id)
    if admin_tag_line:
        await context.bot.send_message(chat_id=chat.id, text=f"ØªÙ†Ø¨ÙŠÙ‡ Ù„Ù„Ø¥Ø¯Ø§Ø±Ø©: {admin_tag_line}\nØªÙ… ØªØ­Ø°ÙŠØ± {target.full_name}.")

    if count >= WARN_LIMIT:
        try:
            await context.bot.ban_chat_member(chat_id=chat.id, user_id=target.id)
            await context.bot.unban_chat_member(chat_id=chat.id, user_id=target.id, only_if_banned=True)
            await context.bot.send_message(chat_id=chat.id, text=f"ðŸš« ØªÙ… Ø·Ø±Ø¯ {target.full_name} Ø¨Ø¹Ø¯ Ø§Ù„ÙˆØµÙˆÙ„ Ø¥Ù„Ù‰ {WARN_LIMIT} ØªØ­Ø°ÙŠØ±Ø§Øª.")
        except (BadRequest, Forbidden):
            await context.bot.send_message(chat_id=chat.id, text="ØªØ¹Ø°Ø± Ø·Ø±Ø¯ Ø§Ù„Ø¹Ø¶Ùˆ ØªÙ„Ù‚Ø§Ø¦ÙŠÙ‹Ø§. ØªØ£ÙƒØ¯ Ù…Ù† ØµÙ„Ø§Ø­ÙŠØ§Øª Ø§Ù„Ø¨ÙˆØª.")
    return count


def relative_period_counts(timeline: list[float], now_ts: float) -> tuple[int, int, int]:
    day = int(sum(1 for ts in timeline if now_ts - ts <= 86400))
    week = int(sum(1 for ts in timeline if now_ts - ts <= 86400 * 7))
    month = int(sum(1 for ts in timeline if now_ts - ts <= 86400 * 30))
    return day, week, month


def effective_rules_text(settings: dict[str, object]) -> str:
    text = str(settings.get("rules_text", "")).strip()
    return text if text else RULES_TEXT


def _count_recent_events(items: list[object], now_ts: float, window_seconds: int) -> int:
    count = 0
    for item in items:
        timestamp = item if isinstance(item, (int, float)) else None
        if timestamp is None and isinstance(item, (tuple, list)) and item:
            first = item[0]
            if isinstance(first, (int, float)):
                timestamp = first
        if timestamp is None:
            continue
        if now_ts - float(timestamp) <= window_seconds:
            count += 1
    return count


def _top_users_for_period(
    stats: dict[str, object],
    now_ts: float,
    window_seconds: int,
    *,
    limit: int = 10,
) -> list[tuple[object, int]]:
    timeline = stats.get("user_timeline", [])
    timeline = timeline if isinstance(timeline, list) else []
    counts: dict[object, int] = {}
    for entry in timeline:
        if not isinstance(entry, (tuple, list)) or len(entry) < 2:
            continue
        user_id, timestamp = entry[0], entry[1]
        if not isinstance(timestamp, (int, float)):
            continue
        if now_ts - float(timestamp) > window_seconds:
            continue
        counts[user_id] = int(counts.get(user_id, 0)) + 1
    ranking = sorted(counts.items(), key=lambda item: item[1], reverse=True)
    return ranking[:limit]


def _peak_hours_for_period(
    timeline: list[object],
    now_ts: float,
    window_seconds: int,
    *,
    limit: int = 3,
) -> list[tuple[int, int]]:
    hour_counts: dict[int, int] = {}
    for item in timeline:
        if not isinstance(item, (int, float)):
            continue
        ts = float(item)
        if now_ts - ts > window_seconds:
            continue
        hour = datetime.fromtimestamp(ts).hour
        hour_counts[hour] = int(hour_counts.get(hour, 0)) + 1
    ranking = sorted(hour_counts.items(), key=lambda item: item[1], reverse=True)
    return ranking[:limit]


def build_cleanup_overview_text(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    *,
    days: int = 7,
) -> str:
    stats = message_stats(context, chat_id)
    now_ts = time.time()
    window_seconds = max(1, days) * 86400
    names = stats.get("user_names", {})
    names = names if isinstance(names, dict) else {}
    ranking = _top_users_for_period(stats, now_ts, window_seconds, limit=10)
    peaks = _peak_hours_for_period(stats.get("timeline", []) if isinstance(stats.get("timeline", []), list) else [], now_ts, window_seconds, limit=3)

    lines = [f"ðŸ§¹ Ø¹Ø±Ø¶ ØªÙ†Ø¸ÙŠÙ ØªÙ„Ù‚Ø§Ø¦ÙŠ ({days} ÙŠÙˆÙ…):", "Ø£ÙƒØ«Ø± 10 Ø£Ø¹Ø¶Ø§Ø¡ Ù†Ø´Ø§Ø·Ù‹Ø§:"]
    if ranking:
        for idx, (uid, count) in enumerate(ranking, start=1):
            display = names.get(uid) or names.get(str(uid)) or f"ID {uid}"
            lines.append(f"{idx}. {display}: {count} Ø±Ø³Ø§Ù„Ø©")
    else:
        lines.append("Ù„Ø§ ØªÙˆØ¬Ø¯ Ø¨ÙŠØ§Ù†Ø§Øª ÙƒØ§ÙÙŠØ© Ø¨Ø¹Ø¯.")

    lines.append("Ø£ÙƒØ«Ø± Ø£ÙˆÙ‚Ø§Øª Ø§Ù„Ø±Ø³Ø§Ø¦Ù„:")
    if peaks:
        for hour, count in peaks:
            lines.append(f"- {hour:02d}:00 - {hour:02d}:59 ({count} Ø±Ø³Ø§Ù„Ø©)")
    else:
        lines.append("- Ù„Ø§ ØªÙˆØ¬Ø¯ Ø¨ÙŠØ§Ù†Ø§Øª ÙƒØ§ÙÙŠØ© Ø¨Ø¹Ø¯.")
    return "\n".join(lines)


def build_periodic_report_text(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    *,
    days: int,
    title: str,
) -> str:
    stats = message_stats(context, chat_id)
    now_ts = time.time()
    window_seconds = max(1, days) * 86400
    timeline = stats.get("timeline", [])
    links_timeline = stats.get("links_timeline", [])
    violations_timeline = stats.get("violations_timeline", [])
    timeline = timeline if isinstance(timeline, list) else []
    links_timeline = links_timeline if isinstance(links_timeline, list) else []
    violations_timeline = violations_timeline if isinstance(violations_timeline, list) else []

    messages_count = _count_recent_events(timeline, now_ts, window_seconds)
    links_count = _count_recent_events(links_timeline, now_ts, window_seconds)
    violations_count = _count_recent_events(violations_timeline, now_ts, window_seconds)

    lines = [
        title,
        f"Ø¹Ø¯Ø¯ Ø§Ù„Ø±Ø³Ø§Ø¦Ù„: {messages_count}",
        f"Ø¹Ø¯Ø¯ Ø§Ù„Ø±ÙˆØ§Ø¨Ø·: {links_count}",
        f"Ø¹Ø¯Ø¯ Ø§Ù„Ù…Ø®Ø§Ù„ÙØ§Øª: {violations_count}",
        "",
        build_cleanup_overview_text(context, chat_id, days=days),
    ]
    return "\n".join(lines)


async def maybe_pin_message(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    message_id: int,
) -> None:
    try:
        await context.bot.pin_chat_message(chat_id=chat_id, message_id=message_id, disable_notification=True)
    except (BadRequest, Forbidden):
        return


def looks_like_help_request(text: str) -> bool:
    normalized = normalize_arabic_text(text)
    keywords = (
        "Ù…Ø³Ø§Ø¹Ø¯Ø©",
        "Ø³Ø§Ø¹Ø¯ÙˆÙ†ÙŠ",
        "Ù…Ø­ØªØ§Ø¬ Ù…Ø³Ø§Ø¹Ø¯Ø©",
        "Ù…Ø­ØªØ§Ø¬ Ù…Ø³Ø§Ø¹Ø¯Ù‡",
        "Ø§Ù„Ø­Ù‚ÙˆÙ†ÙŠ",
        "help",
        "support",
    )
    return any(keyword in normalized for keyword in keywords)


async def maybe_send_help_mention(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    settings: dict[str, object],
) -> None:
    message = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not message or not chat or not user:
        return
    if not bool(settings.get("auto_mention_help", True)):
        return
    text = extract_message_text(message.text, message.caption)
    if not text or not looks_like_help_request(text):
        return

    cache = help_mentions_state(context, chat.id)
    now_ts = time.time()
    last_sent = float(cache.get(user.id, 0))
    if now_ts - last_sent < HELP_MENTION_COOLDOWN_SECONDS:
        return
    cache[user.id] = now_ts

    safe_name = html.escape(user.full_name)
    mention = f"<a href=\"tg://user?id={user.id}\">{safe_name}</a>"
    await context.bot.send_message(
        chat_id=chat.id,
        text=f"ðŸ†˜ {mention} Ø·Ù„Ø¨ Ù…Ø³Ø§Ø¹Ø¯Ø©.\nØ§ÙƒØªØ¨ /Ø§Ù„Ø§ÙˆØ§Ù…Ø± Ø£Ùˆ ØªÙˆØ§ØµÙ„ Ù…Ø¹ Ø£Ø­Ø¯ Ø§Ù„Ù…Ø´Ø±ÙÙŠÙ†.",
        parse_mode="HTML",
    )


async def daily_report_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    job = context.job
    chat_id = job.chat_id if job else None
    if chat_id is None:
        return
    settings = group_settings(context, chat_id)
    if not bool(settings.get("daily_report_enabled", True)):
        return
    text = build_periodic_report_text(context, chat_id, days=1, title="ðŸ“Š ØªÙ‚Ø±ÙŠØ± ÙŠÙˆÙ…ÙŠ Ù„Ù„Ø¬Ø±ÙˆØ¨")
    await context.bot.send_message(chat_id=chat_id, text=text)


async def weekly_report_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    job = context.job
    chat_id = job.chat_id if job else None
    if chat_id is None:
        return
    settings = group_settings(context, chat_id)
    if not bool(settings.get("weekly_report_enabled", True)):
        return
    text = build_periodic_report_text(context, chat_id, days=7, title="ðŸ“Š ØªÙ‚Ø±ÙŠØ± Ø£Ø³Ø¨ÙˆØ¹ÙŠ Ù„Ù„Ù…Ø´Ø±ÙÙŠÙ†")
    admin_tag_line = await admin_mentions(context, chat_id)
    if admin_tag_line:
        text = f"{admin_tag_line}\n\n{text}"
    await context.bot.send_message(chat_id=chat_id, text=text)


def ensure_group_report_jobs(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> None:
    if context.job_queue is None:
        return
    settings = group_settings(context, chat_id)
    jobs_spec = (
        ("daily", bool(settings.get("daily_report_enabled", True)), daily_report_job, DAILY_REPORT_SECONDS),
        ("weekly", bool(settings.get("weekly_report_enabled", True)), weekly_report_job, WEEKLY_REPORT_SECONDS),
    )
    for key, enabled, callback, interval in jobs_spec:
        job_name = f"group_{key}_report_{chat_id}"
        current_jobs = context.job_queue.get_jobs_by_name(job_name)
        if enabled and not current_jobs:
            context.job_queue.run_repeating(
                callback,
                interval=interval,
                first=interval,
                chat_id=chat_id,
                name=job_name,
            )
        if not enabled and current_jobs:
            for job in current_jobs:
                job.schedule_removal()


def extract_text_argument(text: str, prefixes: tuple[str, ...]) -> str | None:
    stripped = text.strip()
    for prefix in prefixes:
        if stripped.startswith(prefix):
            return stripped[len(prefix) :].strip()

    normalized_text = normalize_arabic_text(stripped)
    split_original = stripped.split()
    for prefix in prefixes:
        normalized_prefix = normalize_arabic_text(prefix)
        if normalized_text.startswith(normalized_prefix):
            prefix_words = len(normalized_prefix.split())
            if len(split_original) >= prefix_words:
                return " ".join(split_original[prefix_words:]).strip()
    return None


def moderation_commands_text() -> str:
    extra = (
        "\n\nðŸ“‹ ØªÙ†Ø¸ÙŠÙ… Ø§Ù„Ø¬Ø±ÙˆØ¨:\n"
        "/ØªØ¹ÙŠÙŠÙ†_Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† <Ø§Ù„Ù†Øµ>\n"
        "/ØªÙØ¹ÙŠÙ„_ØªØ«Ø¨ÙŠØª_Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† /ØªØ¹Ø·ÙŠÙ„_ØªØ«Ø¨ÙŠØª_Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†\n"
        "/Ø§Ø¹Ù„Ø§Ù† <Ø§Ù„Ù†Øµ>\n"
        "/ØªÙØ¹ÙŠÙ„_ØªØ«Ø¨ÙŠØª_Ø§Ù„Ø§Ø¹Ù„Ø§Ù†Ø§Øª /ØªØ¹Ø·ÙŠÙ„_ØªØ«Ø¨ÙŠØª_Ø§Ù„Ø§Ø¹Ù„Ø§Ù†Ø§Øª\n"
        "/ØªÙØ¹ÙŠÙ„_Ù…Ù†Ø´Ù†_Ø§Ù„Ù…Ø³Ø§Ø¹Ø¯Ø© /ØªØ¹Ø·ÙŠÙ„_Ù…Ù†Ø´Ù†_Ø§Ù„Ù…Ø³Ø§Ø¹Ø¯Ø©\n\n"
        "ðŸ“Š Ø§Ù„ØªÙ‚Ø§Ø±ÙŠØ±:\n"
        "/ØªÙ‚Ø±ÙŠØ±_ÙŠÙˆÙ…ÙŠ /ØªÙ‚Ø±ÙŠØ±_Ø§Ø³Ø¨ÙˆØ¹ÙŠ /Ø¹Ø±Ø¶_ØªÙ†Ø¸ÙŠÙ\n"
        "/ØªÙØ¹ÙŠÙ„_Ø§Ù„ØªÙ‚Ø±ÙŠØ±_Ø§Ù„ÙŠÙˆÙ…ÙŠ /ØªØ¹Ø·ÙŠÙ„_Ø§Ù„ØªÙ‚Ø±ÙŠØ±_Ø§Ù„ÙŠÙˆÙ…ÙŠ\n"
        "/ØªÙØ¹ÙŠÙ„_Ø§Ù„ØªÙ‚Ø±ÙŠØ±_Ø§Ù„Ø§Ø³Ø¨ÙˆØ¹ÙŠ /ØªØ¹Ø·ÙŠÙ„_Ø§Ù„ØªÙ‚Ø±ÙŠØ±_Ø§Ù„Ø§Ø³Ø¨ÙˆØ¹ÙŠ"
    )
    return ALL_COMMANDS_TEXT + extra


async def group_statistics_report(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat = update.effective_chat
    if not chat:
        return
    stats = message_stats(context, chat.id)
    total = int(stats.get("total_messages", 0))
    deleted = int(stats.get("deleted_messages", 0))
    user_messages = stats.get("user_messages", {})
    user_names = stats.get("user_names", {})
    timeline = stats.get("timeline", [])
    links_timeline = stats.get("links_timeline", [])
    violations_timeline = stats.get("violations_timeline", [])
    timeline = timeline if isinstance(timeline, list) else []
    links_timeline = links_timeline if isinstance(links_timeline, list) else []
    violations_timeline = violations_timeline if isinstance(violations_timeline, list) else []
    joins = join_stats(context, chat.id)
    joins_recent = joins.get("recent", [])
    joins_recent = joins_recent if isinstance(joins_recent, list) else []
    now_ts = time.time()
    day_count, week_count, month_count = relative_period_counts(timeline, now_ts)
    day_links, week_links, month_links = relative_period_counts(links_timeline, now_ts)
    day_violations = _count_recent_events(violations_timeline, now_ts, 86400)
    week_violations = _count_recent_events(violations_timeline, now_ts, 86400 * 7)
    month_violations = _count_recent_events(violations_timeline, now_ts, 86400 * 30)
    new_today = int(sum(1 for ts in joins_recent if now_ts - ts <= 86400))

    top_line = "Ù„Ø§ ÙŠÙˆØ¬Ø¯ Ø¨ÙŠØ§Ù†Ø§Øª ÙƒØ§ÙÙŠØ© Ø¨Ø¹Ø¯."
    ranking_lines: list[str] = []
    if isinstance(user_messages, dict) and user_messages:
        ranking = sorted(user_messages.items(), key=lambda item: int(item[1]), reverse=True)
        top_user_id, top_count = ranking[0]
        top_name = top_user_id
        if isinstance(user_names, dict):
            top_name = user_names.get(top_user_id, top_user_id)
        top_line = f"Ø§Ù„Ø£ÙƒØ«Ø± Ù†Ø´Ø§Ø·Ù‹Ø§: {top_name} ({top_count} Ø±Ø³Ø§Ù„Ø©)"
        for idx, (uid, count) in enumerate(ranking[:5], start=1):
            display = user_names.get(uid, uid) if isinstance(user_names, dict) else uid
            ranking_lines.append(f"{idx}. {display}: {count}")

    text_lines = [
        "ðŸ“Š Ø¥Ø­ØµØ§Ø¦ÙŠØ§Øª Ø§Ù„Ø¬Ø±ÙˆØ¨",
        f"Ø¹Ø¯Ø¯ Ø§Ù„Ø±Ø³Ø§Ø¦Ù„: {total}",
        f"Ø¹Ø¯Ø¯ Ø§Ù„Ø±Ø³Ø§Ø¦Ù„ Ø§Ù„Ù…Ø­Ø°ÙˆÙØ©: {deleted}",
        f"Ø¥Ø­ØµØ§Ø¦ÙŠØ§Øª ÙŠÙˆÙ…ÙŠØ©: {day_count}",
        f"Ø¥Ø­ØµØ§Ø¦ÙŠØ§Øª Ø£Ø³Ø¨ÙˆØ¹ÙŠØ©: {week_count}",
        f"Ø¥Ø­ØµØ§Ø¦ÙŠØ§Øª Ø´Ù‡Ø±ÙŠØ©: {month_count}",
        f"Ø±ÙˆØ§Ø¨Ø· (ÙŠÙˆÙ…ÙŠ/Ø£Ø³Ø¨ÙˆØ¹ÙŠ/Ø´Ù‡Ø±ÙŠ): {day_links}/{week_links}/{month_links}",
        f"Ù…Ø®Ø§Ù„ÙØ§Øª (ÙŠÙˆÙ…ÙŠ/Ø£Ø³Ø¨ÙˆØ¹ÙŠ/Ø´Ù‡Ø±ÙŠ): {day_violations}/{week_violations}/{month_violations}",
        f"Ø§Ù„Ø£Ø¹Ø¶Ø§Ø¡ Ø§Ù„Ø¬Ø¯Ø¯ (Ø§Ù„ÙŠÙˆÙ…): {new_today}",
        f"Ø¥Ø¬Ù…Ø§Ù„ÙŠ Ø§Ù„Ù…Ù†Ø¶Ù…ÙŠÙ† Ø§Ù„Ù…Ø³Ø¬Ù„ÙŠÙ†: {int(joins.get('total', 0))}",
        top_line,
    ]
    if ranking_lines:
        text_lines.append("ØªØ±ØªÙŠØ¨ Ø§Ù„Ø£Ø¹Ø¶Ø§Ø¡ Ù†Ø´Ø§Ø·Ù‹Ø§:")
        text_lines.extend(ranking_lines)
    await reply(update, "\n".join(text_lines))


def contains_blocked_word(text: str, blocked_words: set[str]) -> bool:
    normalized = normalize_arabic_text(text)
    return any(word in normalized for word in blocked_words)


def maybe_detect_spam(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    user_id: int,
) -> bool:
    now_ts = time.time()
    user_times = recent_message_times(context, chat_id).setdefault(user_id, [])
    user_times.append(now_ts)
    user_times[:] = [ts for ts in user_times if now_ts - ts <= SPAM_WINDOW_SECONDS]
    return len(user_times) > SPAM_MESSAGES_LIMIT


def maybe_detect_duplicate(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    user_id: int,
    normalized_text: str,
) -> bool:
    now_ts = time.time()
    entries = recent_text_by_user(context, chat_id).setdefault(user_id, [])
    entries[:] = [(txt, ts) for txt, ts in entries if now_ts - ts <= DUPLICATE_WINDOW_SECONDS]
    same_count = sum(1 for txt, _ in entries if txt == normalized_text)
    entries.append((normalized_text, now_ts))
    return same_count + 1 >= DUPLICATE_REPEAT_LIMIT


async def apply_violation(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    reason: str,
) -> None:
    message = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not message or not chat or not user:
        return

    if await safe_delete_message(context, chat.id, message.message_id):
        record_deleted_message(context, chat.id)
    if message.text:
        skip_text_router_message_ids(context, chat.id).add(message.message_id)

    warnings_count = await issue_warning(update, context, user, reason, automatic=True)
    settings = group_settings(context, chat.id)
    if warnings_count < WARN_LIMIT and bool(settings.get("auto_restrict_on_violation", True)):
        until_date = int(time.time()) + AUTO_RESTRICT_SECONDS
        try:
            await context.bot.restrict_chat_member(
                chat_id=chat.id,
                user_id=user.id,
                permissions=MUTED_CHAT_PERMISSIONS,
                until_date=until_date,
            )
            await context.bot.send_message(
                chat_id=chat.id,
                text=f"ðŸ”’ ØªÙ… ØªÙ‚ÙŠÙŠØ¯ {user.full_name} Ù…Ø¤Ù‚ØªÙ‹Ø§ Ø¨Ø³Ø¨Ø¨ Ù…Ø®Ø§Ù„ÙØ© Ø§Ù„Ù‚ÙˆØ§Ø¹Ø¯.",
            )
        except (BadRequest, Forbidden):
            await context.bot.send_message(chat_id=chat.id, text="ØªØ¹Ø°Ø± ØªÙ‚ÙŠÙŠØ¯ Ø§Ù„Ø¹Ø¶Ùˆ ØªÙ„Ù‚Ø§Ø¦ÙŠÙ‹Ø§. ØªØ£ÙƒØ¯ Ù…Ù† ØµÙ„Ø§Ø­ÙŠØ§Øª Ø§Ù„Ø¨ÙˆØª.")


def parse_violation_reason(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    settings: dict[str, object],
) -> str | None:
    message = update.effective_message
    if not message:
        return None

    text = extract_message_text(message.text, message.caption)
    normalized = normalize_arabic_text(text) if text else ""
    blocked_words = set(settings.get("blocked_words", BAD_WORDS_DEFAULT))

    if bool(settings.get("lock_chat")):
        return "Ø§Ù„Ø¯Ø±Ø¯Ø´Ø© Ù…Ù‚ÙÙˆÙ„Ø© Ø­Ø§Ù„ÙŠÙ‹Ø§."
    if bool(settings.get("lock_photos")) and bool(message.photo):
        return "Ø¥Ø±Ø³Ø§Ù„ Ø§Ù„ØµÙˆØ± Ù…Ù‚ÙÙˆÙ„ ÙÙŠ Ù‡Ø°Ø§ Ø§Ù„Ø¬Ø±ÙˆØ¨."
    if bool(settings.get("lock_videos")) and bool(message.video):
        return "Ø¥Ø±Ø³Ø§Ù„ Ø§Ù„ÙÙŠØ¯ÙŠÙˆ Ù…Ù‚ÙÙˆÙ„ ÙÙŠ Ù‡Ø°Ø§ Ø§Ù„Ø¬Ø±ÙˆØ¨."
    if bool(settings.get("lock_stickers")) and bool(message.sticker):
        return "Ø¥Ø±Ø³Ø§Ù„ Ø§Ù„Ù…Ù„ØµÙ‚Ø§Øª Ù…Ù‚ÙÙˆÙ„ ÙÙŠ Ù‡Ø°Ø§ Ø§Ù„Ø¬Ø±ÙˆØ¨."
    if bool(settings.get("lock_animations")) and bool(message.animation):
        return "Ø¥Ø±Ø³Ø§Ù„ Ø§Ù„ØµÙˆØ± Ø§Ù„Ù…ØªØ­Ø±ÙƒØ© Ù…Ù‚ÙÙˆÙ„ ÙÙŠ Ù‡Ø°Ø§ Ø§Ù„Ø¬Ø±ÙˆØ¨."

    if text:
        if bool(settings.get("anti_long_messages", True)):
            max_length = int(settings.get("max_message_length", MAX_MESSAGE_LENGTH_DEFAULT))
            if len(text) > max_length:
                return f"Ø§Ù„Ø±Ø³Ø§Ù„Ø© Ø·ÙˆÙŠÙ„Ø© Ø¬Ø¯Ù‹Ø§ (Ø£ÙƒØ«Ø± Ù…Ù† {max_length} Ø­Ø±ÙÙ‹Ø§)."

        has_link = bool(URL_REGEX.search(text))
        if bool(settings.get("lock_links")) and has_link:
            return "Ø§Ù„Ø±ÙˆØ§Ø¨Ø· Ù…Ù‚ÙÙˆÙ„Ø© ÙÙŠ Ù‡Ø°Ø§ Ø§Ù„Ø¬Ø±ÙˆØ¨."
        if bool(settings.get("anti_links", True)) and has_link:
            return "Ù…Ø®Ø§Ù„ÙØ© Ø±ÙˆØ§Ø¨Ø·: Ø§Ù„Ø±ÙˆØ§Ø¨Ø· Ø§Ù„Ø®Ø§Ø±Ø¬ÙŠØ© ØºÙŠØ± Ù…Ø³Ù…ÙˆØ­Ø©."
        if bool(settings.get("block_group_invites", True)) and GROUP_INVITE_REGEX.search(text):
            return "Ù…Ø®Ø§Ù„ÙØ© Ø¯Ø¹ÙˆØ§Øª: ÙŠÙ…Ù†Ø¹ Ù†Ø´Ø± Ø¯Ø¹ÙˆØ§Øª Ø¬Ø±ÙˆØ¨Ø§Øª Ø£Ø®Ø±Ù‰."
        if bool(settings.get("anti_bad_words", True)) and contains_blocked_word(text, blocked_words):
            return "Ù…Ø®Ø§Ù„ÙØ© Ø£Ù„ÙØ§Ø¸: ØªÙ… Ø±ØµØ¯ ÙƒÙ„Ù…Ø§Øª Ù…Ù…Ù†ÙˆØ¹Ø©."

        if bool(settings.get("anti_spam", True)) and update.effective_chat and update.effective_user:
            if maybe_detect_spam(context, update.effective_chat.id, update.effective_user.id):
                return "Ø³Ø¨Ø§Ù…: Ø¥Ø±Ø³Ø§Ù„ Ø¹Ø¯Ø© Ø±Ø³Ø§Ø¦Ù„ Ø¨Ø³Ø±Ø¹Ø© ÙƒØ¨ÙŠØ±Ø©."
        if bool(settings.get("anti_duplicates", True)) and update.effective_chat and update.effective_user and normalized:
            if maybe_detect_duplicate(context, update.effective_chat.id, update.effective_user.id, normalized):
                return "Ø³Ø¨Ø§Ù…: ØªÙƒØ±Ø§Ø± Ù†ÙØ³ Ø§Ù„Ø±Ø³Ø§Ù„Ø© Ø¹Ø¯Ø© Ù…Ø±Ø§Øª."

    return None


def clear_user_warnings(context: ContextTypes.DEFAULT_TYPE, chat_id: int, user_id: int) -> int:
    warnings = warning_counters(context, chat_id)
    removed = int(warnings.pop(user_id, 0))
    return removed


def clear_all_warnings(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> int:
    warnings = warning_counters(context, chat_id)
    removed = len(warnings)
    warnings.clear()
    return removed


async def delete_tracked_messages_for_user(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    user_id: int,
    *,
    limit: int = 80,
) -> int:
    buckets = tracked_message_ids(context, chat_id)
    ids = list(buckets.get(user_id, []))
    if not ids:
        return 0
    deleted = 0
    for message_id in reversed(ids[-limit:]):
        if await safe_delete_message(context, chat_id, message_id):
            deleted += 1
    return deleted


async def delete_recent_tracked_messages(
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    *,
    limit: int = 120,
) -> int:
    buckets = tracked_message_ids(context, chat_id)
    ids: list[int] = []
    for bucket in buckets.values():
        if isinstance(bucket, list):
            ids.extend(bucket[-40:])
    ids = list(dict.fromkeys(ids))
    deleted = 0
    for message_id in reversed(ids[-limit:]):
        if await safe_delete_message(context, chat_id, message_id):
            deleted += 1
    return deleted


async def complete_captcha_if_valid(update: Update, context: ContextTypes.DEFAULT_TYPE, text: str) -> bool:
    message = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not message or not chat or not user:
        return False
    if chat.type not in {"group", "supergroup"}:
        return False

    pending = captcha_challenges(context, chat.id).get(user.id)
    if not pending:
        return False

    normalized = normalize_arabic_text(text)
    if not (normalized.startswith("ØªØ­Ù‚Ù‚") or normalized.startswith("/ØªØ­Ù‚Ù‚")):
        return False

    answer_text = text.split(maxsplit=1)[1].strip() if len(text.split(maxsplit=1)) > 1 else ""
    if not answer_text:
        await reply(update, "Ø§ÙƒØªØ¨ Ø§Ù„ØªØ­Ù‚Ù‚ Ø¨Ø§Ù„Ø´ÙƒÙ„: ØªØ­Ù‚Ù‚ <Ø§Ù„Ø¥Ø¬Ø§Ø¨Ø©>")
        return True

    now_ts = time.time()
    expires_at = float(pending.get("expires_at", 0))
    if now_ts > expires_at:
        captcha_challenges(context, chat.id).pop(user.id, None)
        await reply(update, "Ø§Ù†ØªÙ‡Ù‰ ÙˆÙ‚Øª Ø§Ù„ØªØ­Ù‚Ù‚. Ø³ÙŠØªÙ… Ø§Ø¹ØªØ¨Ø§Ø±Ùƒ Ù…Ø®Ø§Ù„ÙÙ‹Ø§.")
        await apply_violation(update, context, "ÙØ´Ù„ ÙÙŠ Ø§Ù„ØªØ­Ù‚Ù‚ (Captcha).")
        return True

    expected = str(pending.get("answer", ""))
    if answer_text.strip() == expected:
        captcha_challenges(context, chat.id).pop(user.id, None)
        try:
            await context.bot.restrict_chat_member(
                chat_id=chat.id,
                user_id=user.id,
                permissions=FULL_CHAT_PERMISSIONS,
            )
        except (BadRequest, Forbidden):
            pass
        await reply(update, f"âœ… ØªÙ… Ø§Ù„ØªØ­Ù‚Ù‚ Ø¨Ù†Ø¬Ø§Ø­ ÙŠØ§ {user.full_name}.")
    else:
        await apply_violation(update, context, "Ø¥Ø¬Ø§Ø¨Ø© ØªØ­Ù‚Ù‚ Ø®Ø§Ø·Ø¦Ø©.")
    return True


async def moderation_guard(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not message or not chat or not user:
        return
    if chat.type not in {"group", "supergroup"}:
        return
    if message.new_chat_members or message.left_chat_member:
        return
    if user.is_bot:
        return

    record_group_message(update, context)
    settings = group_settings(context, chat.id)
    ensure_group_report_jobs(context, chat.id)
    await maybe_send_help_mention(update, context, settings)

    if await is_admin_user(context, chat.id, user.id):
        return

    text = extract_message_text(message.text, message.caption)
    pending = captcha_challenges(context, chat.id).get(user.id)
    if pending:
        normalized = normalize_arabic_text(text)
        if not (normalized.startswith("ØªØ­Ù‚Ù‚") or normalized.startswith("/ØªØ­Ù‚Ù‚")):
            if await safe_delete_message(context, chat.id, message.message_id):
                record_deleted_message(context, chat.id)
            skip_text_router_message_ids(context, chat.id).add(message.message_id)
            return

    reason = parse_violation_reason(update, context, settings)
    if reason:
        await apply_violation(update, context, reason)


async def handle_group_management_command(update: Update, context: ContextTypes.DEFAULT_TYPE, text: str) -> bool:
    message = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not message or not chat or not user:
        return False
    if chat.type not in {"group", "supergroup"}:
        return False

    command_key, args_text = command_key_from_text(text)
    if not command_key:
        return False

    command_map = {
        "Ø·Ø±Ø¯": "kick",
        "Ø­Ø¸Ø±": "ban",
        "Ø§Ù„ØºØ§Ø¡ Ø§Ù„Ø­Ø¸Ø±": "unban",
        "ØªÙ‚ÙŠÙŠØ¯": "restrict",
        "ÙÙƒ Ø§Ù„ØªÙ‚ÙŠÙŠØ¯": "unrestrict",
        "Ø±ÙØ¹ Ø§Ø¯Ù…Ù†": "promote",
        "ØªÙ†Ø²ÙŠÙ„ Ø§Ø¯Ù…Ù†": "demote",
        "ÙƒØªÙ…": "mute",
        "Ø§Ù„ØºØ§Ø¡ Ø§Ù„ÙƒØªÙ…": "unmute",
        "ØªØ­Ø°ÙŠØ±": "warn",
        "Ù…Ø³Ø­ Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª": "clear_warnings",
        "Ø¹Ø¯Ø¯ Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª": "warning_count",
        "Ø³Ø¬Ù„ Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª": "warning_log",
        "Ù‚ÙÙ„ Ø§Ù„Ø¯Ø±Ø¯Ø´Ø©": "lock_chat",
        "ÙØªØ­ Ø§Ù„Ø¯Ø±Ø¯Ø´Ø©": "unlock_chat",
        "Ù‚ÙÙ„ Ø§Ù„Ø±ÙˆØ§Ø¨Ø·": "lock_links",
        "ÙØªØ­ Ø§Ù„Ø±ÙˆØ§Ø¨Ø·": "unlock_links",
        "Ù‚ÙÙ„ Ø§Ù„ØµÙˆØ±": "lock_photos",
        "ÙØªØ­ Ø§Ù„ØµÙˆØ±": "unlock_photos",
        "Ù‚ÙÙ„ Ø§Ù„ÙÙŠØ¯ÙŠÙˆ": "lock_videos",
        "ÙØªØ­ Ø§Ù„ÙÙŠØ¯ÙŠÙˆ": "unlock_videos",
        "Ù‚ÙÙ„ Ø§Ù„Ù…Ù„ØµÙ‚Ø§Øª": "lock_stickers",
        "ÙØªØ­ Ø§Ù„Ù…Ù„ØµÙ‚Ø§Øª": "unlock_stickers",
        "Ù‚ÙÙ„ Ø§Ù„Ù…ØªØ­Ø±ÙƒØ©": "lock_animations",
        "ÙØªØ­ Ø§Ù„Ù…ØªØ­Ø±ÙƒØ©": "unlock_animations",
        "Ø­Ø°Ù Ø±Ø³Ø§Ù„Ø©": "delete_message",
        "ØªÙ†Ø¸ÙŠÙ Ø§Ù„Ø±Ø³Ø§Ø¦Ù„": "clean_messages",
        "Ø­Ø°Ù Ø±Ø³Ø§Ø¦Ù„ Ø¹Ø¶Ùˆ": "clean_user_messages",
        "Ø§Ù„Ø§Ø­ØµØ§Ø¦ÙŠØ§Øª": "stats",
        "Ø§Ù„Ù…Ø´Ø±ÙÙŠÙ†": "admins",
        "Ù…Ø¹Ù„ÙˆÙ…Ø§Øª Ø¹Ø¶Ùˆ": "member_info",
        "Ø§ÙŠØ¯ÙŠ": "ids",
        "Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†": "rules",
        "Ø§Ù„Ø§ÙˆØ§Ù…Ø±": "commands",
        "Ù„Ø¹Ø¨Ø©": "games",
        "Ø³Ø¤Ø§Ù„": "quiz",
        "ØªØ­Ø¯ÙŠ": "challenge_game",
        "ØªØ±ØªÙŠØ¨ Ø§Ù„ÙØ§Ø¦Ø²ÙŠÙ†": "scoreboard",
        "Ù†Ù‚Ø§Ø·ÙŠ": "my_score",
        "Ø§Ù„ÙƒÙ„Ù…Ø§Øª Ø§Ù„Ù…Ø­Ø¸ÙˆØ±Ø©": "show_blocked_words",
        "Ø§Ø¶Ø§ÙØ© ÙƒÙ„Ù…Ø©": "add_blocked_word",
        "Ø­Ø°Ù ÙƒÙ„Ù…Ø©": "remove_blocked_word",
        "ØªØ¹ÙŠÙŠÙ† Ø±Ø³Ø§Ù„Ø© Ø§Ù„ØªØ±Ø­ÙŠØ¨": "set_welcome",
        "ØªØ¹ÙŠÙŠÙ† Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†": "set_rules_text",
        "ØªØ¹ÙŠÙŠÙ† Ø±Ø§Ø¨Ø· Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†": "set_rules_link",
        "ØªØ¹ÙŠÙŠÙ† ØµÙˆØ±Ø© Ø§Ù„ØªØ±Ø­ÙŠØ¨": "set_welcome_image",
        "Ø§Ø¹Ù„Ø§Ù†": "announcement",
        "ØªÙØ¹ÙŠÙ„ ØªØ«Ø¨ÙŠØª Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†": "enable_pin_rules",
        "ØªØ¹Ø·ÙŠÙ„ ØªØ«Ø¨ÙŠØª Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†": "disable_pin_rules",
        "ØªÙØ¹ÙŠÙ„ ØªØ«Ø¨ÙŠØª Ø§Ù„Ø§Ø¹Ù„Ø§Ù†Ø§Øª": "enable_pin_announcements",
        "ØªØ¹Ø·ÙŠÙ„ ØªØ«Ø¨ÙŠØª Ø§Ù„Ø§Ø¹Ù„Ø§Ù†Ø§Øª": "disable_pin_announcements",
        "ØªÙØ¹ÙŠÙ„ Ù…Ù†Ø´Ù† Ø§Ù„Ù…Ø³Ø§Ø¹Ø¯Ø©": "enable_help_mention",
        "ØªØ¹Ø·ÙŠÙ„ Ù…Ù†Ø´Ù† Ø§Ù„Ù…Ø³Ø§Ø¹Ø¯Ø©": "disable_help_mention",
        "ØªÙ‚Ø±ÙŠØ± ÙŠÙˆÙ…ÙŠ": "daily_report",
        "ØªÙ‚Ø±ÙŠØ± Ø§Ø³Ø¨ÙˆØ¹ÙŠ": "weekly_report",
        "Ø¹Ø±Ø¶ ØªÙ†Ø¸ÙŠÙ": "cleanup_overview",
        "ØªÙØ¹ÙŠÙ„ Ø§Ù„ØªÙ‚Ø±ÙŠØ± Ø§Ù„ÙŠÙˆÙ…ÙŠ": "enable_daily_report",
        "ØªØ¹Ø·ÙŠÙ„ Ø§Ù„ØªÙ‚Ø±ÙŠØ± Ø§Ù„ÙŠÙˆÙ…ÙŠ": "disable_daily_report",
        "ØªÙØ¹ÙŠÙ„ Ø§Ù„ØªÙ‚Ø±ÙŠØ± Ø§Ù„Ø§Ø³Ø¨ÙˆØ¹ÙŠ": "enable_weekly_report",
        "ØªØ¹Ø·ÙŠÙ„ Ø§Ù„ØªÙ‚Ø±ÙŠØ± Ø§Ù„Ø§Ø³Ø¨ÙˆØ¹ÙŠ": "disable_weekly_report",
        "ØªØ­Ù‚Ù‚": "captcha_answer",
    }
    action = command_map.get(command_key)
    if not action:
        return False
    settings = group_settings(context, chat.id)
    ensure_group_report_jobs(context, chat.id)

    if action == "commands":
        await reply(update, moderation_commands_text())
        return True
    if action == "rules":
        rules_text = effective_rules_text(settings)
        sent = await context.bot.send_message(chat_id=chat.id, text=rules_text)
        if bool(settings.get("auto_pin_rules", True)) and await is_admin_user(context, chat.id, user.id):
            await maybe_pin_message(context, chat.id, sent.message_id)
        return True
    if action == "ids":
        await reply(update, f"ðŸ†” Ø¢ÙŠØ¯ÙŠÙƒ: {user.id}\nðŸ†” Ø¢ÙŠØ¯ÙŠ Ø§Ù„Ø¬Ø±ÙˆØ¨: {chat.id}")
        return True
    if action == "games":
        await games(update, context)
        return True
    if action == "quiz":
        await quiz_question(update, context)
        return True
    if action == "challenge_game":
        await challenge(update, context)
        return True
    if action == "stats":
        await group_statistics_report(update, context)
        return True
    if action == "daily_report":
        report_text = build_periodic_report_text(context, chat.id, days=1, title="ðŸ“Š ØªÙ‚Ø±ÙŠØ± ÙŠÙˆÙ…ÙŠ Ù„Ù„Ø¬Ø±ÙˆØ¨")
        await context.bot.send_message(chat_id=chat.id, text=report_text)
        return True
    if action == "weekly_report":
        report_text = build_periodic_report_text(context, chat.id, days=7, title="ðŸ“Š ØªÙ‚Ø±ÙŠØ± Ø£Ø³Ø¨ÙˆØ¹ÙŠ Ù„Ù„Ù…Ø´Ø±ÙÙŠÙ†")
        admin_tag_line = await admin_mentions(context, chat.id)
        if admin_tag_line:
            report_text = f"{admin_tag_line}\n\n{report_text}"
        await context.bot.send_message(chat_id=chat.id, text=report_text)
        return True
    if action == "cleanup_overview":
        overview = build_cleanup_overview_text(context, chat.id, days=7)
        await context.bot.send_message(chat_id=chat.id, text=overview)
        return True
    if action == "scoreboard":
        board = score_board(context, chat.id)
        if not board:
            await reply(update, "Ù„Ø§ ÙŠÙˆØ¬Ø¯ ØªØ±ØªÙŠØ¨ ÙØ§Ø¦Ø²ÙŠÙ† Ø¨Ø¹Ø¯. Ø§Ø¨Ø¯Ø£ÙˆØ§ Ø§Ù„Ø£Ù„Ø¹Ø§Ø¨ Ø£ÙˆÙ„Ù‹Ø§ ðŸŽ®")
            return True
        names = message_stats(context, chat.id).get("user_names", {})
        ranking = sorted(board.items(), key=lambda item: item[1], reverse=True)[:10]
        lines = ["ðŸ† ØªØ±ØªÙŠØ¨ Ø§Ù„ÙØ§Ø¦Ø²ÙŠÙ†:"]
        for idx, (uid, points) in enumerate(ranking, start=1):
            display = names.get(uid, uid) if isinstance(names, dict) else uid
            lines.append(f"{idx}. {display}: {points} Ù†Ù‚Ø·Ø©")
        await reply(update, "\n".join(lines))
        return True
    if action == "my_score":
        board = score_board(context, chat.id)
        points = int(board.get(user.id, 0))
        await reply(update, f"ðŸŽ¯ Ù†Ù‚Ø§Ø·Ùƒ Ø§Ù„Ø­Ø§Ù„ÙŠØ©: {points}")
        return True
    if action == "show_blocked_words":
        words = settings.get("blocked_words", BAD_WORDS_DEFAULT)
        if not words:
            await reply(update, "Ù„Ø§ ØªÙˆØ¬Ø¯ ÙƒÙ„Ù…Ø§Øª Ù…Ø­Ø¸ÙˆØ±Ø© Ø­Ø§Ù„ÙŠÙ‹Ø§.")
            return True
        sorted_words = sorted(str(item) for item in set(words))
        await reply(update, "ðŸš« Ù‚Ø§Ø¦Ù…Ø© Ø§Ù„ÙƒÙ„Ù…Ø§Øª Ø§Ù„Ù…Ø­Ø¸ÙˆØ±Ø©:\n" + "\n".join(f"- {word}" for word in sorted_words))
        return True
    if action == "captcha_answer":
        handled = await complete_captcha_if_valid(update, context, text)
        if not handled:
            await reply(update, "Ù„Ø§ ÙŠÙˆØ¬Ø¯ Ø·Ù„Ø¨ ØªØ­Ù‚Ù‚ Ù†Ø´Ø· Ù„Ùƒ Ø­Ø§Ù„ÙŠÙ‹Ø§.")
        return True

    if action == "admins":
        try:
            admins = await context.bot.get_chat_administrators(chat.id)
            lines = ["ðŸ‘® Ø§Ù„Ù…Ø´Ø±ÙÙˆÙ†:"]
            for item in admins:
                badge = "â­" if item.status == "creator" else "â€¢"
                lines.append(f"{badge} {item.user.full_name}")
            await reply(update, "\n".join(lines))
        except (BadRequest, Forbidden):
            await reply(update, "ØªØ¹Ø°Ø± Ø¬Ù„Ø¨ Ù‚Ø§Ø¦Ù…Ø© Ø§Ù„Ù…Ø´Ø±ÙÙŠÙ†.")
        return True

    if action == "member_info":
        target, _ = await resolve_target_user(update, context, args_text)
        target = target or user
        warn_count = int(warning_counters(context, chat.id).get(target.id, 0))
        username_line = f"@{target.username}" if target.username else "ØºÙŠØ± Ù…ØªÙˆÙØ±"
        await reply(
            update,
            f"ðŸ‘¤ Ø§Ù„Ø§Ø³Ù…: {target.full_name}\nðŸ†” Ø§Ù„Ø¢ÙŠØ¯ÙŠ: {target.id}\nðŸ”– Ø§Ù„ÙŠÙˆØ²Ø±: {username_line}\nâš ï¸ Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª: {warn_count}",
        )
        return True

    admin_required = {
        "kick",
        "ban",
        "unban",
        "restrict",
        "unrestrict",
        "promote",
        "demote",
        "mute",
        "unmute",
        "warn",
        "clear_warnings",
        "warning_count",
        "warning_log",
        "lock_chat",
        "unlock_chat",
        "lock_links",
        "unlock_links",
        "lock_photos",
        "unlock_photos",
        "lock_videos",
        "unlock_videos",
        "lock_stickers",
        "unlock_stickers",
        "lock_animations",
        "unlock_animations",
        "delete_message",
        "clean_messages",
        "clean_user_messages",
        "set_welcome",
        "set_rules_text",
        "set_rules_link",
        "set_welcome_image",
        "announcement",
        "enable_pin_rules",
        "disable_pin_rules",
        "enable_pin_announcements",
        "disable_pin_announcements",
        "enable_help_mention",
        "disable_help_mention",
        "daily_report",
        "weekly_report",
        "cleanup_overview",
        "enable_daily_report",
        "disable_daily_report",
        "enable_weekly_report",
        "disable_weekly_report",
        "add_blocked_word",
        "remove_blocked_word",
    }
    if action in admin_required and not await ensure_group_admin(update, context):
        return True

    if action == "set_welcome":
        if not args_text.strip():
            await reply(update, "Ø§ÙƒØªØ¨: /ØªØ¹ÙŠÙŠÙ†_Ø±Ø³Ø§Ù„Ø©_Ø§Ù„ØªØ±Ø­ÙŠØ¨ <Ø§Ù„Ù†Øµ>\nØ§Ø³ØªØ®Ø¯Ù… {name} Ù„Ø§Ø³Ù… Ø§Ù„Ø¹Ø¶Ùˆ Ùˆ{group} Ù„Ø§Ø³Ù… Ø§Ù„Ø¬Ø±ÙˆØ¨.")
            return True
        settings["welcome_message"] = args_text.strip()
        await reply(update, "âœ… ØªÙ… Ø­ÙØ¸ Ø±Ø³Ø§Ù„Ø© Ø§Ù„ØªØ±Ø­ÙŠØ¨ Ø§Ù„Ø¬Ø¯ÙŠØ¯Ø©.")
        return True

    if action == "set_rules_text":
        if not args_text.strip():
            await reply(update, "Ø§ÙƒØªØ¨: /ØªØ¹ÙŠÙŠÙ†_Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† <Ù†Øµ Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†>")
            return True
        settings["rules_text"] = args_text.strip()
        await reply(update, "âœ… ØªÙ… Ø­ÙØ¸ Ù†Øµ Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† Ø§Ù„Ø¬Ø¯ÙŠØ¯.")
        return True

    if action == "set_rules_link":
        if not args_text.strip():
            await reply(update, "Ø§ÙƒØªØ¨: /ØªØ¹ÙŠÙŠÙ†_Ø±Ø§Ø¨Ø·_Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† <link>")
            return True
        settings["rules_link"] = args_text.strip()
        await reply(update, "âœ… ØªÙ… Ø­ÙØ¸ Ø±Ø§Ø¨Ø· Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†.")
        return True

    if action == "set_welcome_image":
        if not args_text.strip():
            await reply(update, "Ø§ÙƒØªØ¨: /ØªØ¹ÙŠÙŠÙ†_ØµÙˆØ±Ø©_Ø§Ù„ØªØ±Ø­ÙŠØ¨ <image_url>")
            return True
        settings["welcome_image_url"] = args_text.strip()
        await reply(update, "âœ… ØªÙ… Ø­ÙØ¸ ØµÙˆØ±Ø© Ø§Ù„ØªØ±Ø­ÙŠØ¨.")
        return True

    if action == "announcement":
        if not args_text.strip():
            await reply(update, "Ø§ÙƒØªØ¨: /Ø§Ø¹Ù„Ø§Ù† <Ù†Øµ Ø§Ù„Ø¥Ø¹Ù„Ø§Ù†>")
            return True
        sent = await context.bot.send_message(chat_id=chat.id, text=f"ðŸ“¢ Ø¥Ø¹Ù„Ø§Ù† Ø¥Ø¯Ø§Ø±ÙŠ:\n{args_text.strip()}")
        if bool(settings.get("auto_pin_announcements", True)):
            await maybe_pin_message(context, chat.id, sent.message_id)
        return True

    if action in {"enable_pin_rules", "disable_pin_rules"}:
        settings["auto_pin_rules"] = action == "enable_pin_rules"
        await reply(update, "âœ… ØªÙ… ØªÙØ¹ÙŠÙ„ ØªØ«Ø¨ÙŠØª Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† ØªÙ„Ù‚Ø§Ø¦ÙŠÙ‹Ø§." if action == "enable_pin_rules" else "âœ… ØªÙ… ØªØ¹Ø·ÙŠÙ„ ØªØ«Ø¨ÙŠØª Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ† ØªÙ„Ù‚Ø§Ø¦ÙŠÙ‹Ø§.")
        return True

    if action in {"enable_pin_announcements", "disable_pin_announcements"}:
        settings["auto_pin_announcements"] = action == "enable_pin_announcements"
        await reply(update, "âœ… ØªÙ… ØªÙØ¹ÙŠÙ„ ØªØ«Ø¨ÙŠØª Ø§Ù„Ø¥Ø¹Ù„Ø§Ù†Ø§Øª ØªÙ„Ù‚Ø§Ø¦ÙŠÙ‹Ø§." if action == "enable_pin_announcements" else "âœ… ØªÙ… ØªØ¹Ø·ÙŠÙ„ ØªØ«Ø¨ÙŠØª Ø§Ù„Ø¥Ø¹Ù„Ø§Ù†Ø§Øª ØªÙ„Ù‚Ø§Ø¦ÙŠÙ‹Ø§.")
        return True

    if action in {"enable_help_mention", "disable_help_mention"}:
        settings["auto_mention_help"] = action == "enable_help_mention"
        await reply(update, "âœ… ØªÙ… ØªÙØ¹ÙŠÙ„ Ù…Ù†Ø´Ù† Ø§Ù„Ù…Ø³Ø§Ø¹Ø¯Ø© Ø§Ù„ØªÙ„Ù‚Ø§Ø¦ÙŠ." if action == "enable_help_mention" else "âœ… ØªÙ… ØªØ¹Ø·ÙŠÙ„ Ù…Ù†Ø´Ù† Ø§Ù„Ù…Ø³Ø§Ø¹Ø¯Ø© Ø§Ù„ØªÙ„Ù‚Ø§Ø¦ÙŠ.")
        return True

    if action in {"enable_daily_report", "disable_daily_report"}:
        settings["daily_report_enabled"] = action == "enable_daily_report"
        ensure_group_report_jobs(context, chat.id)
        await reply(update, "âœ… ØªÙ… ØªÙØ¹ÙŠÙ„ Ø§Ù„ØªÙ‚Ø±ÙŠØ± Ø§Ù„ÙŠÙˆÙ…ÙŠ." if action == "enable_daily_report" else "âœ… ØªÙ… ØªØ¹Ø·ÙŠÙ„ Ø§Ù„ØªÙ‚Ø±ÙŠØ± Ø§Ù„ÙŠÙˆÙ…ÙŠ.")
        return True

    if action in {"enable_weekly_report", "disable_weekly_report"}:
        settings["weekly_report_enabled"] = action == "enable_weekly_report"
        ensure_group_report_jobs(context, chat.id)
        await reply(update, "âœ… ØªÙ… ØªÙØ¹ÙŠÙ„ Ø§Ù„ØªÙ‚Ø±ÙŠØ± Ø§Ù„Ø£Ø³Ø¨ÙˆØ¹ÙŠ." if action == "enable_weekly_report" else "âœ… ØªÙ… ØªØ¹Ø·ÙŠÙ„ Ø§Ù„ØªÙ‚Ø±ÙŠØ± Ø§Ù„Ø£Ø³Ø¨ÙˆØ¹ÙŠ.")
        return True

    if action in {"add_blocked_word", "remove_blocked_word"}:
        word = args_text.strip()
        if not word:
            await reply(update, "Ø§ÙƒØªØ¨ Ø§Ù„ÙƒÙ„Ù…Ø© Ø¨Ø¹Ø¯ Ø§Ù„Ø£Ù…Ø± Ù…Ø¨Ø§Ø´Ø±Ø©.")
            return True
        words = set(settings.get("blocked_words", BAD_WORDS_DEFAULT))
        normalized_word = normalize_arabic_text(word)
        if action == "add_blocked_word":
            words.add(normalized_word)
            settings["blocked_words"] = words
            await reply(update, f"âœ… ØªÙ…Øª Ø¥Ø¶Ø§ÙØ© Ø§Ù„ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø­Ø¸ÙˆØ±Ø©: {normalized_word}")
        else:
            words.discard(normalized_word)
            settings["blocked_words"] = words
            await reply(update, f"âœ… ØªÙ…Øª Ø¥Ø²Ø§Ù„Ø© Ø§Ù„ÙƒÙ„Ù…Ø© Ù…Ù† Ø§Ù„Ù‚Ø§Ø¦Ù…Ø©: {normalized_word}")
        return True

    if action in {"lock_chat", "unlock_chat"}:
        locked = action == "lock_chat"
        settings["lock_chat"] = locked
        try:
            perms = MUTED_CHAT_PERMISSIONS if locked else FULL_CHAT_PERMISSIONS
            await context.bot.set_chat_permissions(chat_id=chat.id, permissions=perms)
        except (BadRequest, Forbidden):
            await reply(update, "ØªØ¹Ø°Ø± ØªØ¹Ø¯ÙŠÙ„ ØµÙ„Ø§Ø­ÙŠØ§Øª Ø§Ù„Ø¯Ø±Ø¯Ø´Ø©. ØªØ£ÙƒØ¯ Ù…Ù† ØµÙ„Ø§Ø­ÙŠØ§Øª Ø§Ù„Ø¨ÙˆØª.")
            return True
        await reply(update, "ðŸ”’ ØªÙ… Ù‚ÙÙ„ Ø§Ù„Ø¯Ø±Ø¯Ø´Ø©." if locked else "ðŸ”“ ØªÙ… ÙØªØ­ Ø§Ù„Ø¯Ø±Ø¯Ø´Ø©.")
        return True

    simple_lock_map = {
        "lock_links": ("lock_links", "ðŸ”’ ØªÙ… Ù‚ÙÙ„ Ø§Ù„Ø±ÙˆØ§Ø¨Ø·."),
        "unlock_links": ("lock_links", "ðŸ”“ ØªÙ… ÙØªØ­ Ø§Ù„Ø±ÙˆØ§Ø¨Ø·."),
        "lock_photos": ("lock_photos", "ðŸ”’ ØªÙ… Ù‚ÙÙ„ Ø§Ù„ØµÙˆØ±."),
        "unlock_photos": ("lock_photos", "ðŸ”“ ØªÙ… ÙØªØ­ Ø§Ù„ØµÙˆØ±."),
        "lock_videos": ("lock_videos", "ðŸ”’ ØªÙ… Ù‚ÙÙ„ Ø§Ù„ÙÙŠØ¯ÙŠÙˆ."),
        "unlock_videos": ("lock_videos", "ðŸ”“ ØªÙ… ÙØªØ­ Ø§Ù„ÙÙŠØ¯ÙŠÙˆ."),
        "lock_stickers": ("lock_stickers", "ðŸ”’ ØªÙ… Ù‚ÙÙ„ Ø§Ù„Ù…Ù„ØµÙ‚Ø§Øª."),
        "unlock_stickers": ("lock_stickers", "ðŸ”“ ØªÙ… ÙØªØ­ Ø§Ù„Ù…Ù„ØµÙ‚Ø§Øª."),
        "lock_animations": ("lock_animations", "ðŸ”’ ØªÙ… Ù‚ÙÙ„ Ø§Ù„Ù…ØªØ­Ø±ÙƒØ©."),
        "unlock_animations": ("lock_animations", "ðŸ”“ ØªÙ… ÙØªØ­ Ø§Ù„Ù…ØªØ­Ø±ÙƒØ©."),
    }
    if action in simple_lock_map:
        key, text_message = simple_lock_map[action]
        settings[key] = action.startswith("lock_")
        if key == "lock_links":
            settings["anti_links"] = action.startswith("lock_")
        await reply(update, text_message)
        return True

    if action == "delete_message":
        if message.reply_to_message:
            deleted = await safe_delete_message(context, chat.id, message.reply_to_message.message_id)
            await safe_delete_message(context, chat.id, message.message_id)
            if deleted:
                record_deleted_message(context, chat.id)
                await context.bot.send_message(chat_id=chat.id, text="ðŸ§¹ ØªÙ… Ø­Ø°Ù Ø§Ù„Ø±Ø³Ø§Ù„Ø©.")
            else:
                await reply(update, "ØªØ¹Ø°Ø± Ø­Ø°Ù Ø§Ù„Ø±Ø³Ø§Ù„Ø©.")
        else:
            await reply(update, "Ø§Ø³ØªØ®Ø¯Ù… Ø§Ù„Ø£Ù…Ø± Ø¨Ø§Ù„Ø±Ø¯ Ø¹Ù„Ù‰ Ø§Ù„Ø±Ø³Ø§Ù„Ø© Ø§Ù„Ù…Ø±Ø§Ø¯ Ø­Ø°ÙÙ‡Ø§.")
        return True

    if action == "clean_messages":
        deleted = await delete_recent_tracked_messages(context, chat.id)
        await reply(update, f"ðŸ§¹ ØªÙ… ØªÙ†Ø¸ÙŠÙ {deleted} Ø±Ø³Ø§Ù„Ø© Ø­Ø¯ÙŠØ«Ø©.")
        return True

    if action == "clean_user_messages":
        target, _ = await resolve_target_user(update, context, args_text)
        if not target:
            await reply(update, "Ø­Ø¯Ø¯ Ø§Ù„Ø¹Ø¶Ùˆ Ø¨Ø§Ù„Ø±Ø¯ Ø¹Ù„Ù‰ Ø±Ø³Ø§Ù„ØªÙ‡ Ø£Ùˆ Ø¨Ø¥Ø±Ø³Ø§Ù„ Ø¢ÙŠØ¯ÙŠÙ‡: /Ø­Ø°Ù_Ø±Ø³Ø§Ø¦Ù„_Ø¹Ø¶Ùˆ <id>")
            return True
        deleted = await delete_tracked_messages_for_user(context, chat.id, target.id)
        await reply(update, f"ðŸ§¹ ØªÙ… Ø­Ø°Ù {deleted} Ø±Ø³Ø§Ù„Ø© Ù„Ù„Ø¹Ø¶Ùˆ {target.full_name}.")
        return True

    target, rest = await resolve_target_user(update, context, args_text)
    if action in {
        "kick",
        "ban",
        "unban",
        "restrict",
        "unrestrict",
        "promote",
        "demote",
        "mute",
        "unmute",
        "warn",
    } and not target:
        await reply(update, "Ø­Ø¯Ø¯ Ø§Ù„Ø¹Ø¶Ùˆ Ø¨Ø§Ù„Ø±Ø¯ Ø¹Ù„Ù‰ Ø±Ø³Ø§Ù„ØªÙ‡ Ø£Ùˆ Ø¨ÙƒØªØ§Ø¨Ø© Ø¢ÙŠØ¯ÙŠÙ‡ Ø¨Ø¹Ø¯ Ø§Ù„Ø£Ù…Ø±.")
        return True

    if target and target.id == user.id and action in {"kick", "ban", "restrict", "mute", "warn"}:
        await reply(update, "Ù„Ø§ ÙŠÙ…ÙƒÙ†Ùƒ ØªÙ†ÙÙŠØ° Ù‡Ø°Ø§ Ø§Ù„Ø¥Ø¬Ø±Ø§Ø¡ Ø¹Ù„Ù‰ Ù†ÙØ³Ùƒ.")
        return True

    try:
        if action == "kick" and target:
            await context.bot.ban_chat_member(chat_id=chat.id, user_id=target.id)
            await context.bot.unban_chat_member(chat_id=chat.id, user_id=target.id, only_if_banned=True)
            await reply(update, f"âœ… ØªÙ… Ø·Ø±Ø¯ {target.full_name}.")
            return True

        if action == "ban" and target:
            await context.bot.ban_chat_member(chat_id=chat.id, user_id=target.id)
            await reply(update, f"âœ… ØªÙ… Ø­Ø¸Ø± {target.full_name}.")
            return True

        if action == "unban" and target:
            await context.bot.unban_chat_member(chat_id=chat.id, user_id=target.id, only_if_banned=False)
            await reply(update, f"âœ… ØªÙ… Ø¥Ù„ØºØ§Ø¡ Ø­Ø¸Ø± {target.full_name}.")
            return True

        if action == "restrict" and target:
            until_date = int(time.time()) + AUTO_RESTRICT_SECONDS
            await context.bot.restrict_chat_member(
                chat_id=chat.id,
                user_id=target.id,
                permissions=MUTED_CHAT_PERMISSIONS,
                until_date=until_date,
            )
            await reply(update, f"âœ… ØªÙ… ØªÙ‚ÙŠÙŠØ¯ {target.full_name} Ù…Ø¤Ù‚ØªÙ‹Ø§.")
            return True

        if action == "mute" and target:
            await context.bot.restrict_chat_member(
                chat_id=chat.id,
                user_id=target.id,
                permissions=MUTED_CHAT_PERMISSIONS,
            )
            await reply(update, f"ðŸ”‡ ØªÙ… ÙƒØªÙ… {target.full_name}.")
            return True

        if action in {"unrestrict", "unmute"} and target:
            await context.bot.restrict_chat_member(
                chat_id=chat.id,
                user_id=target.id,
                permissions=FULL_CHAT_PERMISSIONS,
            )
            await reply(update, f"ðŸ”Š ØªÙ… ÙÙƒ Ø§Ù„ØªÙ‚ÙŠÙŠØ¯/Ø§Ù„ÙƒØªÙ… Ø¹Ù† {target.full_name}.")
            return True

        if action == "promote" and target:
            await context.bot.promote_chat_member(
                chat_id=chat.id,
                user_id=target.id,
                can_delete_messages=True,
                can_restrict_members=True,
                can_invite_users=True,
                can_pin_messages=True,
                can_manage_chat=True,
                can_manage_video_chats=True,
                can_manage_topics=True,
            )
            await reply(update, f"âœ… ØªÙ… Ø±ÙØ¹ {target.full_name} Ù…Ø´Ø±ÙÙ‹Ø§.")
            return True

        if action == "demote" and target:
            await context.bot.promote_chat_member(
                chat_id=chat.id,
                user_id=target.id,
                can_change_info=False,
                can_post_messages=False,
                can_edit_messages=False,
                can_delete_messages=False,
                can_invite_users=False,
                can_restrict_members=False,
                can_pin_messages=False,
                can_promote_members=False,
                can_manage_chat=False,
                can_manage_video_chats=False,
                can_manage_topics=False,
            )
            await reply(update, f"âœ… ØªÙ… ØªÙ†Ø²ÙŠÙ„ {target.full_name} Ù…Ù† Ø§Ù„Ø¥Ø¯Ø§Ø±Ø©.")
            return True

        if action == "warn" and target:
            reason = rest if rest else "Ù…Ø®Ø§Ù„ÙØ© Ø§Ù„Ù‚ÙˆØ§Ù†ÙŠÙ†."
            await issue_warning(update, context, target, reason, automatic=False)
            return True

        if action == "warning_count":
            if not target:
                target = user
            count = int(warning_counters(context, chat.id).get(target.id, 0))
            await reply(update, f"âš ï¸ Ø¹Ø¯Ø¯ ØªØ­Ø°ÙŠØ±Ø§Øª {target.full_name}: {count}")
            return True

        if action == "clear_warnings":
            if target:
                removed = clear_user_warnings(context, chat.id, target.id)
                await reply(update, f"âœ… ØªÙ… Ù…Ø³Ø­ {removed} ØªØ­Ø°ÙŠØ± Ù„Ù„Ø¹Ø¶Ùˆ {target.full_name}.")
            else:
                removed = clear_all_warnings(context, chat.id)
                await reply(update, f"âœ… ØªÙ… Ù…Ø³Ø­ Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª Ø¨Ø§Ù„ÙƒØ§Ù…Ù„ ({removed} Ø¹Ø¶Ùˆ).")
            return True

        if action == "warning_log":
            log_lines = warning_log(context, chat.id)
            if not log_lines:
                await reply(update, "Ù„Ø§ ÙŠÙˆØ¬Ø¯ Ø³Ø¬Ù„ ØªØ­Ø°ÙŠØ±Ø§Øª Ø­Ø§Ù„ÙŠÙ‹Ø§.")
            else:
                recent = "\n".join(log_lines[-12:])
                await reply(update, f"ðŸ“’ Ø³Ø¬Ù„ Ø§Ù„ØªØ­Ø°ÙŠØ±Ø§Øª:\n{recent}")
            return True
    except (BadRequest, Forbidden):
        await reply(update, "ØªØ¹Ø°Ø± ØªÙ†ÙÙŠØ° Ø§Ù„Ø£Ù…Ø±. ØªØ£ÙƒØ¯ Ù…Ù† ØµÙ„Ø§Ø­ÙŠØ§Øª Ø§Ù„Ø¨ÙˆØª ÙˆØµÙ„Ø§Ø­ÙŠØ§Øª Ø§Ù„Ù‡Ø¯Ù.")
        return True

    return False


async def games(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    await reply(update, get_games_menu_text(), with_keyboard=True)


async def idea(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    await reply(update, f"ÙÙƒØ±Ø© Ø§Ù„ÙŠÙˆÙ…: {random.choice(FUN_IDEAS)}")


async def challenge(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    await reply(update, f"ØªØ­Ø¯ÙŠ Ø§Ù„ÙŠÙˆÙ…: {random.choice(FUN_CHALLENGES)}")


async def riddle(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    question, answers = random.choice(RIDDLE_BANK)
    riddle_state(context)[update.effective_chat.id] = {normalize_arabic_text(answer) for answer in answers}
    await reply(update, f"ÙØ²ÙˆØ±Ø©:\n{question}\n\nÙ„Ù„Ø¥Ø¬Ø§Ø¨Ø© Ø§Ø±Ø³Ù„ÙŠ: Ø­Ù„ <Ø¥Ø¬Ø§Ø¨ØªÙƒ>")


async def solve_riddle(update: Update, context: ContextTypes.DEFAULT_TYPE, answer: str) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    chat_id = update.effective_chat.id
    state = riddle_state(context)
    current_answers = state.get(chat_id)
    if not current_answers:
        await reply(update, "Ù„Ø§ ØªÙˆØ¬Ø¯ ÙØ²ÙˆØ±Ø© Ù†Ø´Ø·Ø© Ø§Ù„Ø¢Ù†. Ø§Ø±Ø³Ù„ÙŠ: ÙØ²ÙˆØ±Ø©")
        return

    if normalize_arabic_text(answer) in current_answers:
        state.pop(chat_id, None)
        if update.effective_user:
            add_score(context, chat_id, update.effective_user.id, points=2)
        await reply(update, "Ø¥Ø¬Ø§Ø¨Ø© ØµØ­ÙŠØ­Ø©! Ø¨Ø±Ø§ÙÙˆ ðŸ‘\nØ§ÙƒØªØ¨ÙŠ ÙØ²ÙˆØ±Ø© Ù„Ù„Ø­ØµÙˆÙ„ Ø¹Ù„Ù‰ ÙˆØ§Ø­Ø¯Ø© Ø¬Ø¯ÙŠØ¯Ø©.")
        return

    await reply(update, "Ù…Ø´ Ø§Ù„Ø¥Ø¬Ø§Ø¨Ø© Ø§Ù„ØµØ­ÙŠØ­Ø©ØŒ Ø¬Ø±Ø¨ÙŠ Ù…Ø±Ø© Ø«Ø§Ù†ÙŠØ©.")


async def start_number_game(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    target = secrets.randbelow(20) + 1
    number_game_state(context)[update.effective_chat.id] = {"target": target, "attempts": 0}
    await reply(update, "Ø¨Ø¯Ø£Øª Ù„Ø¹Ø¨Ø© Ø§Ù„Ø±Ù‚Ù… ðŸŽ¯\nØ®Ù…Ù‘Ù†ÙŠ Ø±Ù‚Ù…Ù‹Ø§ Ù…Ù† 1 Ø¥Ù„Ù‰ 20 Ø¨ÙƒØªØ§Ø¨Ø©: ØªØ®Ù…ÙŠÙ† <Ø±Ù‚Ù…>")


async def stop_number_game(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    removed = number_game_state(context).pop(update.effective_chat.id, None)
    if removed:
        await reply(update, "ØªÙ… Ø¥ÙŠÙ‚Ø§Ù Ù„Ø¹Ø¨Ø© Ø§Ù„Ø±Ù‚Ù….")
    else:
        await reply(update, "Ù„Ø§ ØªÙˆØ¬Ø¯ Ù„Ø¹Ø¨Ø© Ø±Ù‚Ù… Ù†Ø´Ø·Ø©.")


async def guess_number(update: Update, context: ContextTypes.DEFAULT_TYPE, guess_text: str) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    active = number_game_state(context).get(update.effective_chat.id)
    if not active:
        await reply(update, "Ù„Ø§ ØªÙˆØ¬Ø¯ Ù„Ø¹Ø¨Ø© Ù†Ø´Ø·Ø©. Ø§Ø±Ø³Ù„ÙŠ: Ø§Ø¨Ø¯Ø£ Ù„Ø¹Ø¨Ø© Ø±Ù‚Ù…")
        return

    try:
        guess = int(guess_text)
    except ValueError:
        await reply(update, "Ø§Ù„ØªØ®Ù…ÙŠÙ† ÙŠØ¬Ø¨ Ø£Ù† ÙŠÙƒÙˆÙ† Ø±Ù‚Ù…Ù‹Ø§ ØµØ­ÙŠØ­Ù‹Ø§ Ø¨ÙŠÙ† 1 Ùˆ20.")
        return

    if guess < 1 or guess > 20:
        await reply(update, "Ø§Ù„Ø±Ù‚Ù… Ø®Ø§Ø±Ø¬ Ø§Ù„Ù†Ø·Ø§Ù‚. Ø§Ø®ØªØ§Ø±ÙŠ Ù…Ù† 1 Ø¥Ù„Ù‰ 20.")
        return

    active["attempts"] += 1
    target = active["target"]
    attempts = active["attempts"]
    if guess == target:
        number_game_state(context).pop(update.effective_chat.id, None)
        await reply(update, f"Ù…Ù…ØªØ§Ø²! Ø§Ù„Ø±Ù‚Ù… Ø§Ù„ØµØ­ÙŠØ­ Ù‡Ùˆ {target} ðŸŽ‰\nØ¹Ø¯Ø¯ Ø§Ù„Ù…Ø­Ø§ÙˆÙ„Ø§Øª: {attempts}")
    elif guess < target:
        await reply(update, "Ø£Ø¹Ù„Ù‰ Ù‚Ù„ÙŠÙ„Ù‹Ø§ ðŸ”¼")
    else:
        await reply(update, "Ø£Ù‚Ù„ Ù‚Ù„ÙŠÙ„Ù‹Ø§ ðŸ”½")


async def quiz_question(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    question, accepted_answers = random.choice(QUIZ_BANK)
    quiz_state(context)[update.effective_chat.id] = {normalize_arabic_text(item) for item in accepted_answers}
    await reply(update, f"ØªØ­Ø¯ÙŠ Ù…Ø¹Ù„ÙˆÙ…Ø§Øª ðŸ§ \n{question}\n\nØ¬Ø§ÙˆØ¨ÙŠ Ø¨Ù€: Ø¬ÙˆØ§Ø¨ <Ø¥Ø¬Ø§Ø¨ØªÙƒ>")


async def quiz_answer(update: Update, context: ContextTypes.DEFAULT_TYPE, answer_text: str) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    chat_id = update.effective_chat.id
    current = quiz_state(context).get(chat_id)
    if not current:
        await reply(update, "Ù„Ø§ ÙŠÙˆØ¬Ø¯ ØªØ­Ø¯ÙŠ Ù…Ø¹Ù„ÙˆÙ…Ø§Øª Ù†Ø´Ø·. Ø§ÙƒØªØ¨ÙŠ: ØªØ­Ø¯ÙŠ Ù…Ø¹Ù„ÙˆÙ…Ø§Øª")
        return

    if normalize_arabic_text(answer_text) in current:
        quiz_state(context).pop(chat_id, None)
        if update.effective_user:
            add_score(context, chat_id, update.effective_user.id, points=3)
        await reply(update, "Ø¥Ø¬Ø§Ø¨Ø© Ù…Ù…ØªØ§Ø²Ø© ðŸ‘\nØ¬Ø§Ù‡Ø²Ø© Ù„ØªØ­Ø¯ÙŠ Ø¬Ø¯ÙŠØ¯ØŸ Ø§ÙƒØªØ¨ÙŠ: ØªØ­Ø¯ÙŠ Ù…Ø¹Ù„ÙˆÙ…Ø§Øª")
        return
    await reply(update, "Ø¥Ø¬Ø§Ø¨Ø© ØºÙŠØ± ØµØ­ÙŠØ­Ø©ØŒ Ø¬Ø±Ø¨ÙŠ Ù…Ø±Ø© Ø«Ø§Ù†ÙŠØ©.")


async def word_puzzle(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    prompt, accepted_answers = random.choice(WORD_PUZZLE_BANK)
    word_game_state(context)[update.effective_chat.id] = {normalize_arabic_text(item) for item in accepted_answers}
    await reply(update, f"Ø®Ù…Ù† ÙƒÙ„Ù…Ø© ðŸ”¤\n{prompt}\n\nØ¬Ø§ÙˆØ¨ÙŠ Ø¨Ù€: Ø­Ù„ ÙƒÙ„Ù…Ø© <Ø¥Ø¬Ø§Ø¨ØªÙƒ>")


async def solve_word_puzzle(update: Update, context: ContextTypes.DEFAULT_TYPE, answer_text: str) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not update.effective_chat:
        return

    chat_id = update.effective_chat.id
    current = word_game_state(context).get(chat_id)
    if not current:
        await reply(update, "Ù„Ø§ ØªÙˆØ¬Ø¯ Ù„Ø¹Ø¨Ø© Ø®Ù…Ù† ÙƒÙ„Ù…Ø© Ù†Ø´Ø·Ø©. Ø§ÙƒØªØ¨ÙŠ: Ø®Ù…Ù† ÙƒÙ„Ù…Ø©")
        return

    if normalize_arabic_text(answer_text) in current:
        word_game_state(context).pop(chat_id, None)
        if update.effective_user:
            add_score(context, chat_id, update.effective_user.id, points=2)
        await reply(update, "ØµØ­ 100% âœ¨\nØ§ÙƒØªØ¨ÙŠ: Ø®Ù…Ù† ÙƒÙ„Ù…Ø© Ù„Ù„ØºØ² Ø¬Ø¯ÙŠØ¯.")
        return
    await reply(update, "Ù…ÙˆÙÙ‚ Ù‚Ø±ÙŠØ¨Ù‹Ø§! Ø¬Ø±Ø¨ÙŠ Ø¥Ø¬Ø§Ø¨Ø© Ø«Ø§Ù†ÙŠØ©.")


async def roll_dice(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    del context
    value = secrets.randbelow(6) + 1
    await reply(update, f"ðŸŽ² Ù†ØªÙŠØ¬Ø© Ø§Ù„Ù†Ø±Ø¯: {value}")


async def flip_coin(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await reject_non_owner_private(update, context):
        return
    del context
    result = random.choice(("ØµÙˆØ±Ø©", "ÙƒØªØ§Ø¨Ø©"))
    await reply(update, f"ðŸª™ Ù†ØªÙŠØ¬Ø© Ø§Ù„Ø¹Ù…Ù„Ø©: {result}")


async def play_rock_paper_scissors(update: Update, context: ContextTypes.DEFAULT_TYPE, choice_text: str) -> None:
    if await reject_non_owner_private(update, context):
        return

    normalized_choice = normalize_arabic_text(choice_text)
    aliases = {
        "Ø­Ø¬Ø±": "Ø­Ø¬Ø±",
        "ÙˆØ±Ù‚Ø©": "ÙˆØ±Ù‚Ø©",
        "ÙˆØ±Ù‚Ù‡": "ÙˆØ±Ù‚Ø©",
        "Ù…Ù‚Øµ": "Ù…Ù‚Øµ",
    }
    user_choice = aliases.get(choice_text, aliases.get(normalized_choice))
    if not user_choice:
        await reply(update, "Ø§Ø®ØªØ§Ø±ÙŠ: Ø­Ø¬Ø± Ø£Ùˆ ÙˆØ±Ù‚Ø© Ø£Ùˆ Ù…Ù‚Øµ.")
        return

    bot_choice = random.choice(("Ø­Ø¬Ø±", "ÙˆØ±Ù‚Ø©", "Ù…Ù‚Øµ"))
    if user_choice == bot_choice:
        result = "ØªØ¹Ø§Ø¯Ù„! ðŸ¤"
    elif (user_choice, bot_choice) in {("Ø­Ø¬Ø±", "Ù…Ù‚Øµ"), ("ÙˆØ±Ù‚Ø©", "Ø­Ø¬Ø±"), ("Ù…Ù‚Øµ", "ÙˆØ±Ù‚Ø©")}:
        result = "ÙØ²ØªÙŠ! ðŸ‘‘"
    else:
        result = "ÙØ²Øª Ø£Ù†Ø§ Ù‡Ø°Ù‡ Ø§Ù„Ù…Ø±Ø© ðŸ˜„"
    await reply(update, f"Ø§Ø®ØªÙŠØ§Ø±Ùƒ: {user_choice}\nØ§Ø®ØªÙŠØ§Ø±ÙŠ: {bot_choice}\n{result}")


async def magic_answer(update: Update, context: ContextTypes.DEFAULT_TYPE, question: str) -> None:
    if await reject_non_owner_private(update, context):
        return
    if not question.strip():
        await reply(update, "Ø§ÙƒØªØ¨ÙŠ Ø§Ù„Ø³Ø¤Ø§Ù„ Ù‡ÙƒØ°Ø§: Ø§Ø³Ø£Ù„ <Ø³Ø¤Ø§Ù„Ùƒ>")
        return
    await reply(update, f"Ø³Ø¤Ø§Ù„Ùƒ: {question.strip()}\nØ§Ù„Ø¬ÙˆØ§Ø¨: {random.choice(MAGIC_ANSWERS)}")


async def text_router(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    if not message or not message.text:
        return

    chat = update.effective_chat
    text = message.text.strip()
    if not text:
        return

    if chat and chat.type in {"group", "supergroup"}:
        skipped = skip_text_router_message_ids(context, chat.id)
        if message.message_id in skipped:
            skipped.discard(message.message_id)
            return

    if looks_like_ascii_command(text):
        return

    if text.startswith("/") or normalize_arabic_text(text).startswith("ØªØ­Ù‚Ù‚"):
        if await handle_group_management_command(update, context, text):
            return

    if chat and chat.type in {"group", "supergroup"}:
        bot_username = (context.bot.username or "").lower()
        lower_text = text.lower()
        if bot_username and f"@{bot_username}" in lower_text:
            await reply(update, random.choice(("Ø£Ù†Ø§ Ù‡Ù†Ø§ ðŸ›¡ï¸", "ØªØ­Øª Ø£Ù…Ø±ÙƒÙ… ÙŠØ§ Ø¬Ù…Ø§Ø¹Ø© ðŸ‘‹", "Ù…ÙˆØ¬ÙˆØ¯ Ù„Ù„Ù…Ø³Ø§Ø¹Ø¯Ø© ÙˆØ§Ù„ØªÙ†Ø¸ÙŠÙ… âœ…")))
            return
        if "Ø§Ù„Ø¨ÙˆØª" in normalize_arabic_text(text):
            await reply(update, random.choice(("Ø­Ø§Ø±Ø³ Ø§Ù„Ø¬Ø±ÙˆØ¨ Ø­Ø§Ø¶Ø± ðŸ›¡ï¸", "Ø£Ù†Ø§ Ù…Ø¹Ø§ÙƒÙ….. ÙƒÙŠÙ Ø£Ø³Ø§Ø¹Ø¯ØŸ", "Ø¬Ø§Ù‡Ø² Ù„Ù„ØªÙ†Ø¸ÙŠÙ… ÙˆØ§Ù„Ø­Ù…Ø§ÙŠØ©.")))
            return

    normalized = normalize_arabic_text(text)
    if normalized in {"start"}:
        await start(update, context)
        return

    if await reject_non_owner_private(update, context):
        return

    payload = extract_owner_payload(text)
    if payload is None:
        normalized = normalize_arabic_text(text)

        if normalized in {"الاوامر", "الأوامر"}:
            await reply(update, moderation_commands_text(), with_keyboard=True)
            return
        if normalized in {"ابدأ", "ابدا", "المساعده", "المساعدة", "القائمة", "قايمه"}:
            await start(update, context)
            return
        if normalized in {"1", "1)"}:
            await games(update, context)
            return
        if normalized in {"2", "2)"}:
            await reply(update, "Ø¯Ø±Ø¯Ø´Ø© Ù…ÙØ¹Ù‘Ù„Ø© âœ… Ø§ÙƒØªØ¨ÙŠ Ø£ÙŠ Ø±Ø³Ø§Ù„Ø©.")
            return
        if normalized in {"3", "3)"}:
            await reply(update, "Ø§ÙƒØªØ¨ÙŠ: ÙØ­Øµ ÙƒÙ„Ù…Ø© <Ù†Ù…ÙˆØ°Ø¬>")
            return
        if normalized in {"4", "4)"}:
            await reply(update, "Ø§ÙƒØªØ¨ÙŠ: ØªØ°ÙƒÙŠØ± <Ø¹Ø¯Ø¯ Ø§Ù„Ø³Ø§Ø¹Ø§Øª>")
            return
        if normalized in {"5", "5)"}:
            await joke(update, context)
            return
        if normalized in {"Ù†ÙƒØªÙ‡", "Ù†ÙƒØªØ©", "ÙØ±ÙØ´Ù‡", "ÙØ±ÙØ´Ø©", "Ù…Ø²Ø§Ø­"}:
            await joke(update, context)
            return
        if normalized in {"Ù†ØµÙŠØ­Ù‡", "Ù†ØµÙŠØ­Ø©"}:
            await tip(update, context)
            return
        if normalized in {"Ø§Ù„Ø¹Ø§Ø¨", "Ø£Ù„Ø¹Ø§Ø¨", "Ø§Ù„Ø£Ù„Ø¹Ø§Ø¨"}:
            await games(update, context)
            return
        if normalized in {"ÙÙƒØ±Ù‡", "ÙÙƒØ±Ø©"}:
            await idea(update, context)
            return
        if normalized in {"ØªØ­Ø¯ÙŠ ÙŠÙˆÙ…ÙŠ", "ØªØ­Ø¯ÙŠ Ø§Ù„ÙŠÙˆÙ…"}:
            await challenge(update, context)
            return
        if normalized in {"Ø¯Ø±Ø¯Ø´Ø©", "Ø§Ù„Ø¯Ø±Ø¯Ø´Ø©", "Ù…Ø­Ø§Ø¯Ø«Ù‡", "Ù…Ø­Ø§Ø¯Ø«Ø©"}:
            await reply(update, "ÙˆØ¶Ø¹ Ø§Ù„Ø¯Ø±Ø¯Ø´Ø© Ø§Ù„ÙˆØ¯ÙŠ Ù…ÙØ¹Ù‘Ù„ Ù„Ù„Ù…Ø§Ù„Ùƒ âœ…\nØ§Ø­ÙƒÙŠ Ø¨Ø±Ø§Ø­ØªÙƒ ÙˆØ£Ù†Ø§ Ø£Ø±Ø¯ Ø¹Ù„ÙŠÙƒ Ø¨Ø´ÙƒÙ„ Ø·Ø¨ÙŠØ¹ÙŠ.")
            return
        if normalized in {"ÙØ²ÙˆØ±Ù‡", "ÙØ²ÙˆØ±Ø©"}:
            await riddle(update, context)
            return
        if normalized in {"Ù„Ø¹Ø¨Ù‡ Ø§Ù„Ø±Ù‚Ù…", "Ù„Ø¹Ø¨Ø© Ø§Ù„Ø±Ù‚Ù…", "Ø§Ø¨Ø¯Ø§ Ù„Ø¹Ø¨Ù‡ Ø±Ù‚Ù…", "Ø§Ø¨Ø¯Ø£ Ù„Ø¹Ø¨Ø© Ø±Ù‚Ù…", "Ø§Ø¨Ø¯Ø£ Ù„Ø¹Ø¨Ù‡ Ø±Ù‚Ù…", "Ø§Ø¨Ø¯Ø§ Ù„Ø¹Ø¨Ø© Ø±Ù‚Ù…"}:
            await start_number_game(update, context)
            return
        if normalized in {"Ø§ÙŠÙ‚Ø§Ù Ø§Ù„Ù„Ø¹Ø¨Ø©", "Ø¥ÙŠÙ‚Ø§Ù Ø§Ù„Ù„Ø¹Ø¨Ø©", "Ø§ÙŠÙ‚Ø§Ù Ø§Ù„Ù„Ø¹Ø¨Ù‡", "Ø¥ÙŠÙ‚Ø§Ù Ø§Ù„Ù„Ø¹Ø¨Ù‡", "Ø§ÙŠÙ‚Ø§Ù Ù„Ø¹Ø¨Ù‡ Ø±Ù‚Ù…", "Ø¥ÙŠÙ‚Ø§Ù Ù„Ø¹Ø¨Ø© Ø±Ù‚Ù…"}:
            await stop_number_game(update, context)
            return
        if normalized in {"ØªØ­Ø¯ÙŠ Ù…Ø¹Ù„ÙˆÙ…Ø§Øª", "ØªØ­Ø¯ÙŠ", "Ø³Ø¤Ø§Ù„"}:
            await quiz_question(update, context)
            return
        if normalized in {"Ø®Ù…Ù† ÙƒÙ„Ù…Ø©", "Ø®Ù…Ù‘Ù† ÙƒÙ„Ù…Ø©"}:
            await word_puzzle(update, context)
            return
        if normalized in {"Ù†Ø±Ø¯", "Ø±Ù…ÙŠ Ù†Ø±Ø¯"}:
            await roll_dice(update, context)
            return
        if normalized in {"Ø¹Ù…Ù„Ø©", "Ø±Ù…ÙŠ Ø¹Ù…Ù„Ø©", "Ø§Ø±Ù…ÙŠ Ø¹Ù…Ù„Ø©"}:
            await flip_coin(update, context)
            return
        if normalized in {"Ø­Ø¬Ø±", "ÙˆØ±Ù‚Ù‡", "ÙˆØ±Ù‚Ø©", "Ù…Ù‚Øµ"}:
            await play_rock_paper_scissors(update, context, text)
            return
        if normalized in {"ÙØ­Øµ ÙƒÙ„Ù…Ù‡", "ÙØ­Øµ ÙƒÙ„Ù…Ø©"}:
            await reply(update, "Ø§ÙƒØªØ¨ÙŠ Ù‡ÙƒØ°Ø§: ÙØ­Øµ ÙƒÙ„Ù…Ø© <Ù†Ù…ÙˆØ°Ø¬>\nÙ…Ø«Ø§Ù„: ÙØ­Øµ ÙƒÙ„Ù…Ø© Aa123!test")
            return
        if normalized == "ØªØ°ÙƒÙŠØ±":
            await reply(update, "Ø§ÙƒØªØ¨ÙŠ: ØªØ°ÙƒÙŠØ± <Ø¹Ø¯Ø¯ Ø§Ù„Ø³Ø§Ø¹Ø§Øª>\nÙ…Ø«Ø§Ù„: ØªØ°ÙƒÙŠØ± 24")
            return

        password_candidate = extract_text_argument(text, ("ÙØ­Øµ ÙƒÙ„Ù…Ø©", "ÙØ­Øµ ÙƒÙ„Ù…Ù‡", "ÙØ­Øµ ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ±", "ÙØ­Øµ ÙƒÙ„Ù…Ù‡ Ø§Ù„Ù…Ø±ÙˆØ±"))
        if password_candidate is not None:
            if not password_candidate:
                await reply(update, "Ø§ÙƒØªØ¨ÙŠ Ù‡ÙƒØ°Ø§: ÙØ­Øµ ÙƒÙ„Ù…Ø© <Ù†Ù…ÙˆØ°Ø¬>")
                return
            if len(password_candidate) > MAX_PASSWORD_SAMPLE_LENGTH:
                await reply(update, f"Ø§Ù„Ù†Ù…ÙˆØ°Ø¬ Ø·ÙˆÙŠÙ„ Ø¬Ø¯Ù‹Ø§. Ø§Ù„Ø­Ø¯ Ø§Ù„Ø£Ù‚ØµÙ‰ {MAX_PASSWORD_SAMPLE_LENGTH} Ø­Ø±ÙÙ‹Ø§.")
                return
            level, score, max_score, recommendations = evaluate_password_strength(password_candidate)
            localized_recommendations = localize_password_recommendations(recommendations)
            lines = [f"Ø§Ù„Ù‚ÙˆØ©: {localize_password_level(level)}", f"Ø§Ù„ØªÙ‚ÙŠÙŠÙ…: {score}/{max_score}"]
            if localized_recommendations:
                lines.append("Ù„ØªØ­Ø³ÙŠÙ†Ù‡Ø§:")
                lines.extend(f"- {item}" for item in localized_recommendations)
            await reply(update, "\n".join(maybe_add_joke(lines)))
            return

        passphrase_words = extract_text_argument(text, ("Ø¹Ø¨Ø§Ø±Ø© Ù…Ø±ÙˆØ±", "Ø¹Ø¨Ø§Ø±Ù‡ Ù…Ø±ÙˆØ±"))
        if passphrase_words is not None:
            words = PASSPHRASE_DEFAULT_WORDS
            if passphrase_words:
                try:
                    words = int(passphrase_words)
                except ValueError:
                    await reply(
                        update,
                        f"Ø¹Ø¯Ø¯ Ø§Ù„ÙƒÙ„Ù…Ø§Øª ÙŠØ¬Ø¨ Ø£Ù† ÙŠÙƒÙˆÙ† Ø±Ù‚Ù…Ù‹Ø§ ØµØ­ÙŠØ­Ù‹Ø§ Ø¨ÙŠÙ† {PASSPHRASE_MIN_WORDS} Ùˆ{PASSPHRASE_MAX_WORDS}.",
                    )
                    return
            if words < PASSPHRASE_MIN_WORDS or words > PASSPHRASE_MAX_WORDS:
                await reply(update, f"Ø§Ø®ØªØ§Ø±ÙŠ Ø¹Ø¯Ø¯ ÙƒÙ„Ù…Ø§Øª Ø¨ÙŠÙ† {PASSPHRASE_MIN_WORDS} Ùˆ{PASSPHRASE_MAX_WORDS}.")
                return
            await reply(update, f"Ø¹Ø¨Ø§Ø±Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ø§Ù„Ù…Ù‚ØªØ±Ø­Ø©:\n{generate_passphrase(words)}")
            return

        remind_hours = extract_text_argument(text, ("ØªØ°ÙƒÙŠØ±",))
        if remind_hours is not None:
            if not remind_hours:
                await reply(update, "Ø§ÙƒØªØ¨ÙŠ Ù‡ÙƒØ°Ø§: ØªØ°ÙƒÙŠØ± <Ø¹Ø¯Ø¯ Ø§Ù„Ø³Ø§Ø¹Ø§Øª>")
                return
            await configure_reminder(update, context, remind_hours)
            return

        if normalize_arabic_text(text) in {"Ø§ÙŠÙ‚Ø§Ù Ø§Ù„ØªØ°ÙƒÙŠØ±", "Ø¥ÙŠÙ‚Ø§Ù Ø§Ù„ØªØ°ÙƒÙŠØ±"}:
            await stop_remind(update, context)
            return

        solve_word_answer = extract_text_argument(text, ("Ø­Ù„ ÙƒÙ„Ù…Ø©", "Ø­Ù„ ÙƒÙ„Ù…Ù‡"))
        if solve_word_answer is not None:
            if not solve_word_answer:
                await reply(update, "Ø§ÙƒØªØ¨ÙŠ Ù‡ÙƒØ°Ø§: Ø­Ù„ ÙƒÙ„Ù…Ø© <Ø§Ù„Ø¥Ø¬Ø§Ø¨Ø©>")
                return
            await solve_word_puzzle(update, context, solve_word_answer)
            return

        solve_answer = extract_text_argument(text, ("Ø­Ù„",))
        if solve_answer is not None:
            if not solve_answer:
                await reply(update, "Ø§ÙƒØªØ¨ÙŠ Ù‡ÙƒØ°Ø§: Ø­Ù„ <Ø§Ù„Ø¥Ø¬Ø§Ø¨Ø©>")
                return
            await solve_riddle(update, context, solve_answer)
            return

        quiz_answer_text = extract_text_argument(text, ("Ø¬ÙˆØ§Ø¨", "Ø§Ø¬Ø§Ø¨Ø©", "Ø¥Ø¬Ø§Ø¨Ø©"))
        if quiz_answer_text is not None:
            if not quiz_answer_text:
                await reply(update, "Ø§ÙƒØªØ¨ÙŠ Ù‡ÙƒØ°Ø§: Ø¬ÙˆØ§Ø¨ <Ø¥Ø¬Ø§Ø¨ØªÙƒ>")
                return
            await quiz_answer(update, context, quiz_answer_text)
            return

        ask_question = extract_text_argument(text, ("Ø§Ø³Ø£Ù„", "Ø§Ø³Ø§Ù„"))
        if ask_question is not None:
            await magic_answer(update, context, ask_question)
            return

        guess_value = extract_text_argument(text, ("ØªØ®Ù…ÙŠÙ†",))
        if guess_value is not None:
            if not guess_value:
                await reply(update, "Ø§ÙƒØªØ¨ÙŠ Ù‡ÙƒØ°Ø§: ØªØ®Ù…ÙŠÙ† <Ø±Ù‚Ù…>")
                return
            await guess_number(update, context, guess_value)
            return

        owner_id = context.application.bot_data.get("owner_id")
        user_id = update.effective_user.id if update.effective_user else None
        if is_owner_user(user_id, owner_id) and update.effective_chat and update.effective_chat.type == "private":
            smart_reply = await build_owner_chat_reply(text, context, user_id)
            await reply(update, smart_reply, with_keyboard=False)
            return
        await reply(update, "Ø§ÙƒØªØ¨ÙŠ (Ø§Ù„Ù‚Ø§Ø¦Ù…Ø©) Ù„Ø¹Ø±Ø¶ Ø§Ù„Ø®ÙŠØ§Ø±Ø§Øª.", with_keyboard=True)
        return

    owner_id = context.application.bot_data.get("owner_id")
    user_id = update.effective_user.id if update.effective_user else None

    if owner_id is None:
        await reply(update, "ÙˆØ¶Ø¹ Ø§Ù„Ù…Ø§Ù„Ùƒ ØºÙŠØ± Ù…ÙØ¹Ù„. Ø§Ø¶Ø¨Ø· TELEGRAM_OWNER_ID Ø£ÙˆÙ„Ø§Ù‹.")
        return

    if not is_owner_user(user_id, owner_id):
        await reply(update, NON_OWNER_PRIVATE_MESSAGE)
        return

    await reply(update, build_owner_reply(payload))


COMMAND_REGISTRY = (
    ("start", "Ø§Ù„Ù‚Ø§Ø¦Ù…Ø© Ø§Ù„Ø±Ø¦ÙŠØ³ÙŠØ©", start),
    ("help", "Ø§Ù„Ù…Ø³Ø§Ø¹Ø¯Ø©", help_command),
    ("password", "ÙØ­Øµ Ù‚ÙˆØ© ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ±", password),
    ("passphrase", "Ø¹Ø¨Ø§Ø±Ø© Ù…Ø±ÙˆØ± Ù‚ÙˆÙŠØ©", passphrase),
    ("tip", "Ù†ØµÙŠØ­Ø© Ø³Ø±ÙŠØ¹Ø©", tip),
    ("joke", "Ù†ÙƒØªØ© Ø£Ù…Ù†ÙŠØ© Ø®ÙÙŠÙØ©", joke),
    ("remind", "Ø¶Ø¨Ø· ØªØ°ÙƒÙŠØ±", remind),
    ("stopremind", "Ø¥ÙŠÙ‚Ø§Ù Ø§Ù„ØªØ°ÙƒÙŠØ±", stop_remind),
    ("games", "Ù‚Ø§Ø¦Ù…Ø© Ø§Ù„Ø£Ù„Ø¹Ø§Ø¨", games),
    ("riddle", "ÙØ²ÙˆØ±Ø©", riddle),
    ("quiz", "ØªØ­Ø¯ÙŠ Ù…Ø¹Ù„ÙˆÙ…Ø§Øª", quiz_question),
    ("word", "Ø®Ù…Ù† ÙƒÙ„Ù…Ø©", word_puzzle),
    ("dice", "Ø±Ù…ÙŠ Ù†Ø±Ø¯", roll_dice),
    ("coin", "Ø±Ù…ÙŠ Ø¹Ù…Ù„Ø©", flip_coin),
)


async def post_init(application: Application) -> None:
    commands = [BotCommand(name, description) for name, description, _ in COMMAND_REGISTRY]
    await application.bot.set_my_commands(commands)


async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    logger.exception("Unhandled exception while processing an update", exc_info=context.error)
    if isinstance(update, Update) and update.effective_message:
        await update.effective_message.reply_text("Ø­Ø¯Ø« Ø®Ø·Ø£ ØºÙŠØ± Ù…ØªÙˆÙ‚Ø¹. Ø­Ø§ÙˆÙ„ÙŠ Ù…Ø±Ø© Ø£Ø®Ø±Ù‰ Ø¨Ø¹Ø¯ Ù‚Ù„ÙŠÙ„.")


def build_application() -> Application:
    token = os.getenv(TOKEN_ENV_NAME, "").strip() or BOT_TOKEN_FALLBACK.strip()
    if not token:
        raise RuntimeError(
            f"Set {TOKEN_ENV_NAME} or BOT_TOKEN_FALLBACK first."
        )

    owner_id = load_owner_id()
    app = Application.builder().token(token).post_init(post_init).build()
    app.bot_data["owner_id"] = owner_id

    if owner_id is None:
        logger.info("Owner-only text mode is disabled. Set %s to enable it.", OWNER_ID_ENV_NAME)
    else:
        logger.info("Owner-only text mode enabled for owner id %s.", owner_id)

    app.add_handler(MessageHandler(filters.ALL, moderation_guard), group=-1)
    for name, _, handler in COMMAND_REGISTRY:
        app.add_handler(CommandHandler(name, handler), group=0)
    app.add_handler(CallbackQueryHandler(start_menu_callback, pattern=r"^start_"))
    app.add_handler(MessageHandler(filters.StatusUpdate.NEW_CHAT_MEMBERS, welcome_new_members))
    app.add_handler(MessageHandler(filters.StatusUpdate.LEFT_CHAT_MEMBER, farewell_member))
    app.add_handler(MessageHandler(filters.COMMAND, text_router), group=1)
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, text_router), group=1)
    app.add_error_handler(error_handler)
    return app


def main() -> None:
    app = build_application()
    logger.info("Bot is running...")
    try:
        app.run_polling(allowed_updates=Update.ALL_TYPES)
    except Conflict:
        logger.error(
            "Telegram 409 Conflict: there is another running instance using the same bot token. "
            "Stop other instances (local/hosting) or rotate token in BotFather."
        )


if __name__ == "__main__":
    main()
