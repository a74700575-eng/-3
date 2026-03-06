from __future__ import annotations

import logging
import os
import random

OWNER_ID_ENV_NAME = "TELEGRAM_OWNER_ID"
OWNER_ID_FALLBACK = ""
OWNER_TRIGGER = "\u0645\u0631\u0627\u0645"

OWNER_PRIVATE_JOKES = (
    "\u0623\u0646\u0627 \u0645\u0639\u0643 \u064a\u0627 \u0645\u0627\u0644\u0643\u060c \u0648\u0628\u0645\u0632\u0627\u062c \u0623\u0645\u0646\u064a \u0639\u0627\u0644\u064a.",
    "\u0637\u0644\u0628\u0643 \u062d\u0627\u0636\u0631 \u064a\u0627 \u0645\u0627\u0644\u0643\u060c \u0648\u0627\u0644\u0627\u062e\u062a\u0631\u0627\u0642 \u0627\u0644\u064a\u0648\u0645 \u0625\u062c\u0627\u0632\u0629.",
    "\u062a\u0645 \u064a\u0627 \u0643\u0628\u064a\u0631\u060c \u0627\u0644\u0628\u0648\u062a \u0641\u064a \u0648\u0636\u0639 \u0627\u0644\u062e\u062f\u0645\u0629 \u0627\u0644\u0645\u0645\u062a\u0627\u0632.",
    "\u0639\u0644\u0649 \u0623\u0645\u0631\u0643\u060c \u0648\u0628\u0648\u0636\u0639 \u0627\u0644\u062d\u0645\u0627\u064a\u0629 \u0648\u0627\u0644\u0641\u0631\u0641\u0634\u0629 \u0645\u0639\u064b\u0627.",
)

logger = logging.getLogger("security_bot")


def load_owner_id() -> int | None:
    raw_owner_id = os.getenv(OWNER_ID_ENV_NAME, "").strip() or OWNER_ID_FALLBACK.strip()
    if not raw_owner_id:
        return None
    try:
        return int(raw_owner_id)
    except ValueError:
        logger.warning("Ignoring invalid %s value. It must be an integer Telegram user id.", OWNER_ID_ENV_NAME)
        return None


def extract_owner_payload(text: str) -> str | None:
    clean_text = text.strip()
    if not clean_text:
        return None

    trigger = OWNER_TRIGGER
    if clean_text == trigger:
        return ""
    if not clean_text.startswith(trigger):
        return None

    suffix = clean_text[len(trigger) :]
    if suffix and not (suffix[0].isspace() or suffix[0] in {":", "-", "\u060c", ","}):
        return None
    return suffix.lstrip(" :-\u060c,")


def is_owner_user(user_id: int | None, owner_id: int | None) -> bool:
    return user_id is not None and owner_id is not None and user_id == owner_id


def build_owner_reply(payload: str, joke: str | None = None) -> str:
    line = joke if joke is not None else random.choice(OWNER_PRIVATE_JOKES)
    if not payload:
        return f"\u062a\u062d\u062a \u0623\u0645\u0631\u0643 \u064a\u0627 \u0645\u0627\u0644\u0643 \u0627\u0644\u0628\u0648\u062a.\n{line}"
    return f"\u0623\u0648\u0627\u0645\u0631\u0643 \u064a\u0627 \u0645\u0627\u0644\u0643. \u0641\u0647\u0645\u062a: {payload}\n{line}"
