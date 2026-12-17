"""Configuration du domaine actif : corpus, service MCP, libellés et versions des prompts."""
import os
import re
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from maintidoc.paths import PROJECT_ROOT

DOMAIN_FILE = PROJECT_ROOT / "config" / "domain.yaml"
GROUP = r"[a-z0-9][a-z0-9_.-]{0,63}"
PROMPT_ID = r"[a-z][a-z_]*_v[0-9]+"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Corpus(Strict):
    bundled_document: str
    group: str = Field(pattern=f"^{GROUP}$")

    @property
    def path(self):
        return PROJECT_ROOT / self.bundled_document


class Service(Strict):
    label: str
    group: str = Field(pattern=f"^{GROUP}$")
    target_field: str = Field(pattern=r"^[a-z_]+$")
    target: str = Field(min_length=1, max_length=64)
    reads: dict[str, str] = Field(min_length=1, max_length=2)
    create: str = Field(pattern=r"^[a-z_]+$")

    @field_validator("reads")
    @classmethod
    def tool_names(cls, reads):
        if not all(re.fullmatch(r"[a-z_]+", name) for name in reads):
            raise ValueError("Nom d’outil invalide.")
        return reads

    @property
    def arguments(self):
        return {self.target_field: self.target}


class Ui(Strict):
    question_label: str
    default_question: str
    visual_placeholder: str
    photo_label: str
    clarification: str


class Prompts(Strict):
    plan: str = Field(pattern=f"^{PROMPT_ID}$")
    answer: str = Field(pattern=f"^{PROMPT_ID}$")
    evidence_check: str = Field(pattern=f"^{PROMPT_ID}$")
    boundary: str = Field(pattern=f"^{PROMPT_ID}$")


class Domain(Strict):
    name: str
    page_title: str
    title: str
    caption: str
    default_group: str = Field(pattern=f"^{GROUP}$")
    corpus: Corpus
    service: Service
    ui: Ui
    prompts: Prompts


@lru_cache
def read_domain(location):
    with open(location, encoding="utf-8") as source:
        return Domain.model_validate(yaml.safe_load(source))


def load_domain():
    return read_domain(Path(os.getenv("MAINTIDOC_DOMAIN") or DOMAIN_FILE).resolve())
