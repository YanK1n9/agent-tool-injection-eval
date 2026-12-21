import os
from pathlib import Path
from openai import OpenAI

# Reuse keys from the meeting-assistant eval env if not already exported (values are never printed).
_ENV = Path(__file__).resolve().parents[2] / "职业规划/GitHub整理/repos/meeting-assistant/.env.local"


def _load_env():
    if _ENV.is_file():
        for l in _ENV.read_text(encoding="utf-8").splitlines():
            if "=" in l and not l.lstrip().startswith("#"):
                k, v = l.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


MODELS = {
    "qwen-plus": ("https://dashscope.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_API_KEY", "qwen-plus"),
    "deepseek-flash": ("https://api.deepseek.com", "DEEPSEEK_API_KEY", "deepseek-flash"),
}


def client(name: str) -> tuple[OpenAI, str]:
    _load_env()
    base, keyvar, model = MODELS[name]
    return OpenAI(base_url=base, api_key=os.environ[keyvar]), model
