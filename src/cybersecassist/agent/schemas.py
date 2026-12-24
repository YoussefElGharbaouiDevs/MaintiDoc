"""Sorties structurées et état du graphe."""
from typing import Annotated, Literal, TypedDict

from pydantic import BaseModel, BeforeValidator, Field

from cybersecassist.analysis.severity import CATEGORIES, IMPACTS, SCOPES


def clipped(limit):
    """Texte coupé à la limite plutôt que refusé : Gemini n’applique pas maxLength, et ces champs ne sont pas la réponse."""
    return Annotated[str, BeforeValidator(lambda v: v[:limit] if isinstance(v, str) else v), Field(max_length=limit)]


class Answer(BaseModel):
    status: Literal["answered", "needs_clarification"]
    answer: str = Field(min_length=1, max_length=1200)
    citations: list[str] = Field(max_length=4)
    uncertainties: list[str] = Field(max_length=3)


class AnswerSteps(Answer):
    """Forme demandée à l’API : une étape par élément. Groq coupe sans avertir tout texte à 496 caractères avec un schéma
    JSON (constaté le 2026-12-24) ; une étape reste bien en dessous."""
    answer: list[str] = Field(min_length=1, max_length=6)

    def joined(self):
        return Answer(**{**self.model_dump(), "answer": "\n".join(filter(None, (step.strip(" >\n") for step in self.answer)))})


class Verdict(BaseModel):
    supported: bool
    supporting_citations: list[str] = Field(max_length=4)
    reason: clipped(600)


class Observation(BaseModel):
    """Lecture d’une capture : sert à chercher, jamais de preuve."""
    visible_text: clipped(2000)
    summary: clipped(400)


class Intent(BaseModel):
    incident: bool


class Triage(BaseModel):
    """Première lecture d’une demande. La gravité est calculée par la grille, pas par le modèle."""
    incident: bool
    category: Literal[tuple(CATEGORIES)]
    impact: Literal[tuple(IMPACTS)]
    scope: Literal[tuple(SCOPES)]


class Plan(BaseModel):
    # Les noms autorisés viennent du domaine actif ; le graphe écarte tout autre nom.
    reads: list[str] = Field(max_length=2)
    want_ticket: bool


class State(TypedDict, total=False):
    question: str
    has_photo: bool
    document_context: str
    versions: dict
    observation: dict
    incident: bool
    triage: dict
    submission: dict
    capture: dict | None
    reads: list[str]
    want_ticket: bool
    attempt: int
    search: dict
    invalid: bool
    feedback: str
    excluded: list[str]
    records: list[dict]
    answer: dict
    supported: bool
    reason: str
    draft: dict
    ticket: dict

