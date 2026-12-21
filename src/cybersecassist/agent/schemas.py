"""Sorties structurées et état du graphe."""
from typing import Literal, TypedDict

from pydantic import BaseModel, Field


class Answer(BaseModel):
    status: Literal["answered", "needs_clarification"]
    answer: str = Field(min_length=1, max_length=1200)
    citations: list[str] = Field(max_length=4)
    uncertainties: list[str] = Field(max_length=3)


class Verdict(BaseModel):
    supported: bool
    supporting_citations: list[str] = Field(max_length=4)
    reason: str = Field(max_length=600)


class Intent(BaseModel):
    incident: bool


class Plan(BaseModel):
    # Les noms autorisés viennent du domaine actif ; le graphe écarte tout autre nom.
    reads: list[str] = Field(max_length=2)
    want_ticket: bool


class State(TypedDict, total=False):
    question: str
    has_photo: bool
    document_context: str
    versions: dict
    incident: bool
    reads: list[str]
    want_ticket: bool
    attempt: int
    search: dict
    records: list[dict]
    answer: dict
    supported: bool
    reason: str
    draft: dict
    ticket: dict

