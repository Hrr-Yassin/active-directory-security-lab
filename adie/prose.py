"""Conservative French and English extraction for ordinary administrative prose."""

import re
from dataclasses import dataclass
from typing import Literal

from pydantic import ValidationError

from .models import BusinessIntent, Intent, Language, MembershipIntent, ObjectIntent, ObjectRef

VERBS = r"create|provision|set up|establish|cr[ée](?:er|ez)|constituer|add|remove|ajout(?:er|ez)|retir(?:er|ez)|disable|d[ée]sactiv(?:er|ez)"
INSTRUCTION = rf"{VERBS}|grant|deny|allow|limit|keep|retain|apply|require|ensure|enable|restrict|autoriser|interdire|conserver|appliquer|limiter|activer"
BOUNDARY = re.compile(
    rf"(?<=[.!?])\s+(?=[\w«“])|;\s+|\s+(?:and|et)\s+(?=(?:{INSTRUCTION})\b)", re.I,
)
MODAL = re.compile(
    r"\b(?:must(?:\s+not)?|shall(?:\s+not)?|should(?:\s+not)?|may(?:\s+not)?|can(?:not|'t)?|"
    r"needs?\s+to|required|prohibited|forbidden|off limits|eligible|only|"
    r"(?:(?:ne|n[’'])\s*)?(?:doit|doivent|devra|devront|devrait|devraient|peut|peuvent)(?:\s+pas)?|"
    r"obligatoir[ea]s?|facultati(?:f|ve)s?|interdit(?:e|es|s)?|r[ée]serv[ée]e?s?|uniquement)\b", re.I,
)
COMMAND = re.compile(rf"(?:^|[,:]\s*|^\s*(?:please|veuillez)\s+)(?:{INSTRUCTION})\b", re.I)
DENIAL = re.compile(
    r"\b(?:must not|shall not|may not|should not|cannot|never|deny|denied|prohibited|forbidden|off limits|"
    r"no access|not entitled|(?:ne\s+|n[’'])(?:doit|doivent|peut|peuvent|devra|devront|devrait|devraient)\s+"
    r"(?:pas|jamais)|interdit\w*|interdire|aucun acc[èe]s|sans acc[èe]s)\b", re.I,
)
OPTIONAL = re.compile(r"\b(?:may|optional|if desired|facultati(?:f|ve)s?|optionnel\w*|peut|peuvent)\b", re.I)
CONSTRAINT = re.compile(
    r"\b(?:only with|only for|only if|only|provided that|subject to|if|when|after|before|"
    r"uniquement avec|uniquement pour|uniquement|si|lorsque|apr[èe]s|avant|[àa] condition|[àa] chaque)\b", re.I,
)
EXCEPTION = re.compile(r"\b(?:except(?: for)?|excluding|unless|sauf|hors|[àa] l[’']exception(?: de)?)\b", re.I)
OWNER = re.compile(r"^(?:(?:directory|business|policy)\s+)?(?:owner|responsable(?: m[ée]tier)?|propri[ée]taire)\s*:\s*(.{1,120})$", re.I)
PATH = r"[A-Za-z0-9][A-Za-z0-9_-]{0,19}(?:/[A-Za-z0-9][A-Za-z0-9_-]{0,19}){0,4}"
OU = r"organizational unit|organisational unit|unit[ée] (?:d[’']organisation|organisationnelle)|u\.?o\.?|ou"
GROUP = r"(?:global )?(?:security )?group|groupe(?: de s[ée]curit[ée])?"
USER = r"(?:disabled )?(?:user account|user identity|user|account)|(?:compte utilisateur|compte|utilisateur|identifiant utilisateur)"
ARTICLE = r"(?:(?:the|a|an|le|la|les|un|une|du|de la)\s+|l[’'])?"
NAME = rf"(?:(?:called|named|nomm[ée]e?|intitul[ée]e?)\s+)?[\"'«“]?(?P<path>{PATH})[\"'»”]?"
MEMBERSHIP = re.compile(
    rf"(?P<verb>add|remove|ajout(?:er|ez)|retir(?:er|ez))\s+{ARTICLE}(?P<kind>{GROUP}|{USER})\s+{NAME}"
    rf"\s+(?:to|from|du|au|dans)\s+{ARTICLE}(?:{GROUP})\s+[\"'«“]?(?P<group>{PATH})[\"'»”]?$", re.I,
)
OBJECT = re.compile(
    rf"(?P<verb>{VERBS})\s+{ARTICLE}(?P<kind>{OU}|{GROUP}|{USER})\s+{NAME}"
    rf"(?:\s+(?:in|under|dans|sous)\s+{ARTICLE}(?:(?:{OU})\s+)?(?P<parent>{PATH}))?$", re.I,
)
ACCESS = re.compile(r"\b(?:acc[èe]s|acc[ée]der|access|share|folder|partage|dossier|permissions?|lecture|[ée]criture)\b", re.I)
RESOURCE = re.compile(
    r"\b(?:to|on|for) (?:the )?(?P<en>[\w-]+(?: [\w-]+){0,4}) (?:share|folder)\b|"
    r"\b(?:partage|dossier)\s+(?P<fr>[\w-]+(?: [\w-]+){0,3}?)(?=[.,!?]|$|\s+(?:pour|sauf|uniquement|si|selon)\b)|"
    r"(?P<unc>\\\\[\w.-]+\\[\w$.-]+)", re.I,
)
AUTHORITY = re.compile(
    r"\b(?:approved by|approval (?:of|from|by)|approuv[ée]e? par|validation (?:de la|des|du|de)|"
    r"accord (?:de la|des|du|de))\s+([^.,;!?]{1,120})", re.I,
)
APPROVES = re.compile(r"\b(?:approv\w*|approuv\w*|validat\w*|grant approval|authori[sz]ation)\b", re.I)
VERIFY = re.compile(r"\b(?:verify|test|v[ée]rifier|tester|confirm)\s+([^.!?;]{1,180})", re.I)
FAMILIES = (
    ("audit", r"audit(?:ed|er|s)?|audit logs?|journalisation|journaux|tra[çc]abilit[ée]"),
    ("delegation", r"delegat\w*|d[ée]l[ée]g\w*|help\s?desk|support de proximit[ée]|r[ée]initialiser|reset passwords?"),
    ("gpo", r"group polic(?:y|ies)|gpo|strat[ée]gi(?:e|es) de groupe"),
    ("lifecycle", r"offboard\w*|onboard\w*|d[ée]part|arriv[ée]e|leaver|joiner|employment ends"),
    ("service_identity", r"gmsa|service (?:account|identity)|compte de service"),
    ("authentication", r"passwords?|mots? de passe|kerberos|mfa|authenticat\w*|lockout|verrouillage"),
    ("security", r"sign(?:ature|ing)|smb|chiffrement|encryption|pare-feu|firewall|baseline|antivirus|laps"),
    ("architecture", r"forests?|for[êe]t|domains?|domaines?|sites?|subnets?|sous-r[ée]seau|dns|replicat\w*"),
    ("membership", r"(?:add|remove|ajout\w*|retir\w*).{1,160}(?:group|groupe)|group membership|appartenance"),
    ("ou", OU),
    ("user", rf"{USER}|administrative identit(?:ies|y)|identit[ée]s? administratives?"),
    ("group", GROUP),
)
FAMILIES = tuple((family, re.compile(rf"\b(?:{pattern})\b", re.I)) for family, pattern in FAMILIES)
FR = re.compile(r"\b(?:les|des|doit|doivent|pour|au|du|être|unité|créer|créez|accès|partage|responsable|ajouter|groupe|facultative)\b", re.I)
EN = re.compile(r"\b(?:the|must|shall|from|should|is|group|create|share|access|only|to|may|in|owner)\b", re.I)


@dataclass(frozen=True)
class Interpretation:
    original: str
    start: int
    end: int
    language: Language
    business: BusinessIntent
    intent: Intent
    owner: str | None = None
    scope: str | None = None
    contextual: bool = False


def language_of(text: str) -> Language:
    fr, en = len(FR.findall(text)), len(EN.findall(text))
    if fr and en and max(fr, en) <= 2 * min(fr, en):
        return "mixed"
    return "fr" if fr > en else "en" if en else "und"


def clause_spans(text: str):
    start = 0
    for boundary in (*BOUNDARY.finditer(text), None):
        end = boundary.start() if boundary else len(text)
        clause = text[start:end]
        trimmed = clause.strip()
        if trimmed:
            left = start + len(clause) - len(clause.lstrip())
            yield trimmed, left, left + len(trimmed)
        if boundary:
            start = boundary.end()


def owner_declaration(text: str) -> str | None:
    match = OWNER.fullmatch(text)
    return match[1].strip() if match else None


def normalize_term(text: str) -> str:
    return " ".join(text.casefold().strip(" .,:\"'«»").split())


def object_kind(text: str) -> str:
    if re.fullmatch(OU, text, re.I):
        return "ou"
    return "group" if re.fullmatch(GROUP, text, re.I) else "user"


def typed_object(text: str) -> tuple[str, Intent | None]:
    # A conditional or negative statement cannot become an unconditional change.
    if DENIAL.search(text) or CONSTRAINT.search(text) or EXCEPTION.search(text) or OPTIONAL.search(text):
        return "", None
    command = re.sub(r"^\s*(?:please|veuillez)\s+|^.{1,100},\s*(?=(?:" + VERBS + r")\b)", "", text, flags=re.I)
    command = command.rstrip(" .!?")
    try:
        if match := MEMBERSHIP.fullmatch(command):
            return "membership", MembershipIntent(
                member=ObjectRef(kind=object_kind(match["kind"]), path=match["path"]),
                group=ObjectRef(kind="group", path=match["group"]),
                present=match["verb"].casefold().startswith(("add", "ajout")),
            )
        match = OBJECT.fullmatch(command)
        if not match:
            return "", None
        kind, verb = object_kind(match["kind"]), match["verb"].casefold()
        if not verb.startswith(("create", "provision", "set up", "establish", "cr", "constituer", "disable", "désactiv", "desactiv")):
            return "", None
        if match["parent"] and "/" in match["path"]:
            return "", None
        path = f"{match['parent']}/{match['path']}" if match["parent"] else match["path"]
        disable = verb.startswith(("disable", "désactiv", "desactiv"))
        if disable and kind != "user":
            return "", None
        return kind, ObjectIntent(
            target=ObjectRef(kind=kind, path=path), disabled=True if disable else None, require_existing=disable,
        )
    except ValidationError:
        return "", None


def access_effect(text: str) -> Literal["allow", "deny", "require"]:
    if DENIAL.search(text):
        return "deny"
    if ACCESS.search(text) and not APPROVES.search(text):
        return "allow"
    if re.search(r"\b(?:allow|grant|autoriser|peut|peuvent|can|may)\b", text, re.I):
        return "allow"
    return "require"


def access_level(text: str) -> Literal["read", "change", "full", "unspecified"]:
    if re.search(r"\b(?:full control|contr[ôo]le total)\b", text, re.I):
        return "full"
    if re.search(r"\b(?:write|change|modify|[ée]criture|modifier|modification)\b", text, re.I):
        return "change"
    return "read" if re.search(r"\b(?:read|lecture|lire)\b", text, re.I) else "unspecified"


def fragment(text: str, expression: re.Pattern) -> list[str]:
    match = expression.search(text)
    return [text[match.start():].strip(" .,!?")[:240]] if match else []


def interpret(text: str, start: int, end: int, owner: str | None, prior_resource: str | None) -> Interpretation | None:
    modal = MODAL.search(text)
    command = COMMAND.search(text)
    if not (modal or command):
        return None
    family, intent = typed_object(text)
    if not family:
        family = next((name for name, pattern in FAMILIES if pattern.search(text)), "")
        if not family or family in {"architecture", "user", "group"}:
            if ACCESS.search(text) or (prior_resource and APPROVES.search(text)):
                family = "resource"
    scope = "managed-OU" if intent is not None else None
    match = RESOURCE.search(text) if family == "resource" else None
    resource = next((value for value in match.groups() if value), None) if match else None
    contextual = False
    if not resource and prior_resource and family == "resource" and re.search(
        r"\b(?:this access|such access|cet acc[èe]s|ce droit|new grants?|nouvelle attribution)\b", text, re.I,
    ):
        resource, contextual = prior_resource, True
    actor = text[:modal.start()].strip(" .,")[:240] if modal else ""
    if command and family == "delegation":
        delegation = re.search(r"\b(?:allow|autoriser|delegate to)\s+(.+?)\s+(?:to|[àa])\s+", text, re.I)
        actor = delegation[1][:240] if delegation else actor
    authorities = [value.strip() for value in AUTHORITY.findall(text) if value.strip()][:12]
    if not authorities and actor and re.search(r"\b(?:must approve|doit approuver|doivent approuver)\b", text, re.I):
        authorities = [actor]
    constraints, exceptions = fragment(text, CONSTRAINT), fragment(text, EXCEPTION)
    business = BusinessIntent(
        family=family or "other", subject=(resource or actor or text.strip(" .!?"))[:240],
        action=(text[modal.end():] if modal and not command else text).strip(" .,:!?")[:240] or text[:240],
        actors=[actor] if actor else [], resource=resource, effect=access_effect(text) if family in {"resource", "delegation"} else (
            "deny" if DENIAL.search(text) else "require"
        ),
        modality="conditional" if constraints or exceptions else "optional" if OPTIONAL.search(text) else "mandatory",
        access_level=access_level(text) if family == "resource" else "unspecified",
        approval_authorities=authorities, constraints=constraints, exceptions=exceptions,
        verification=[value.strip() for value in VERIFY.findall(text) if value.strip()][:12],
    )
    return Interpretation(text, start, end, language_of(text), business, intent or business, owner, scope, contextual)


HEADERS = (
    {"actor", "principal", "role", "acteurs", "acteur", "rôle", "équipe"},
    {"resource", "share", "ressource", "partage"},
    {"access", "permission", "permissions", "accès", "droits"},
    {"owner", "responsable", "propriétaire"},
)


def matrix_columns(cells: list[str]) -> tuple[int, ...] | None:
    labels = [normalize_term(cell) for cell in cells]
    indices = tuple(next((index for index, label in enumerate(labels) if label in choices), -1) for choices in HEADERS)
    return indices if -1 not in indices[:3] else None


def interpret_matrix(text: str, cells: list[str], columns: tuple[int, ...], language: Language) -> Interpretation | None:
    actor, resource, access, owner = (cells[index].strip() if 0 <= index < len(cells) else "" for index in columns)
    if not (actor and resource and access):
        return None
    effect = "deny" if DENIAL.search(access) else "allow" if (
        access_level(access) != "unspecified" or re.search(r"\b(?:allowed|allow|autoris[ée]e?)\b", access, re.I)
    ) else "require"
    constraints, exceptions = fragment(access, CONSTRAINT), fragment(access, EXCEPTION)
    business = BusinessIntent(
        family="resource", subject=resource[:240], resource=resource[:240], actors=[actor[:240]],
        action=access[:240], effect=effect, access_level=access_level(access), constraints=constraints,
        exceptions=exceptions, modality="conditional" if constraints or exceptions else "mandatory",
    )
    return Interpretation(text, 0, len(text), language, business, business, owner[:120] or None)
