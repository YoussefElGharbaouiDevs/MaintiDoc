"""Prompts versionnés dans prompts/<id>.yaml."""
import re
from functools import lru_cache

import yaml
from pydantic import BaseModel, ConfigDict

from maintidoc.domain import PROMPT_ID
from maintidoc.paths import PROJECT_ROOT

PROMPT_DIR = PROJECT_ROOT / "prompts"


class Prompt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    description: str
    system: str
    user: str = ""


@lru_cache
def load_prompt(prompt_id):
    if not re.fullmatch(PROMPT_ID, prompt_id):
        raise ValueError("Identifiant de prompt invalide.")
    with open(PROMPT_DIR / f"{prompt_id}.yaml", encoding="utf-8") as source:
        prompt = Prompt.model_validate(yaml.safe_load(source))
    if prompt.id != prompt_id:
        raise ValueError(f"Le fichier {prompt_id}.yaml déclare l’identifiant {prompt.id}.")
    return prompt
