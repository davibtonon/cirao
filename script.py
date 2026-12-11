import re
from pathlib import Path
from rdflib import Graph, Namespace, Literal, RDF, RDFS, OWL

CORE_IRI = "https://purl.org/cirao/core"
ACTIONS_IRI = "https://purl.org/cirao/actions"

CORE = Namespace(f"{CORE_IRI}#")
ACT = Namespace(f"{ACTIONS_IRI}#")
INST = Namespace("https://purl.org/cirao/instances#")

g = Graph()
g.bind("core", CORE)
g.bind("act", ACT)
g.bind("inst", INST)
g.bind("owl", OWL)
g.bind("rdfs", RDFS)

onto = Namespace(ACTIONS_IRI)[""]
g.add((onto, RDF.type, OWL.Ontology))
g.add((onto, OWL.imports, Namespace(CORE_IRI)[""]))
g.add((onto, RDFS.label, Literal("CIRAO Actions Catalog Module", lang="en")))


def camel(text: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9\s]", "", text)
    return "".join(w.capitalize() for w in clean.split())


def get_or_create(label: str, cls):
    uri = INST[camel(label)]
    if (uri, None, None) not in g:
        g.add((uri, RDF.type, cls))
        g.add((uri, RDF.type, OWL.NamedIndividual))
        g.add((uri, RDFS.label, Literal(label, lang="en")))
    return uri


# 1. Bases de Conhecimento e Fases NIST (Indivíduos de Referência)
kb_d3fend = get_or_create("MITRE D3FEND", CORE.D3FEND)
kb_attack = get_or_create("MITRE ATT&CK", CORE.ATTACK)

phases = {
    "DetectionAnalysis": get_or_create("Detection & Analysis", CORE.DetectionAnalysis),
    "Containment": get_or_create("Containment", CORE.Containment),
    "EradicationRecovery": get_or_create(
        "Eradication & Recovery", CORE.EradicationRecovery
    ),
    "PostIncidentActivity": get_or_create(
        "Post-Incident Activity", CORE.PostIncidentActivity
    ),
}

# 2. Táticas e Técnicas D3FEND <-> ATT&CK
tactic_detect = get_or_create("Detect", CORE.DefensiveTactics)
tactic_isolate = get_or_create("Isolate", CORE.DefensiveTactics)
tactic_evict = get_or_create("Evict", CORE.DefensiveTactics)
tactic_harden = get_or_create("Harden", CORE.DefensiveTactics)

g.add((tactic_detect, CORE.definedInD3FEND, kb_d3fend))
g.add((tactic_isolate, CORE.definedInD3FEND, kb_d3fend))
g.add((tactic_evict, CORE.definedInD3FEND, kb_d3fend))
g.add((tactic_harden, CORE.definedInD3FEND, kb_d3fend))

att_tactic_impact = get_or_create("Impact (TA0040)", CORE.OffensiveTactics)
att_tactic_persist = get_or_create("Persistence (TA0003)", CORE.OffensiveTactics)
g.add((att_tactic_impact, CORE.definedInATTACK, kb_attack))
g.add((att_tactic_persist, CORE.definedInATTACK, kb_attack))

att_t1486 = get_or_create("Data Encrypted for Impact (T1486)", CORE.OffensiveTechniques)
att_t1547 = get_or_create(
    "Boot or Logon Autostart Execution (T1547)", CORE.OffensiveTechniques
)
g.add((att_t1486, CORE.enabledByOffensiveTactic, att_tactic_impact))
g.add((att_t1547, CORE.enabledByOffensiveTactic, att_tactic_persist))

tech_sam = get_or_create(
    "System Activity Monitoring (D3-SAM)", CORE.DefensiveTechniques
)
g.add((tech_sam, CORE.enabledByDefensiveTactic, tactic_detect))

tech_file_evict = get_or_create("File Eviction (D3-FE)", CORE.DefensiveTechniques)
g.add((tech_file_evict, CORE.enabledByDefensiveTactic, tactic_evict))
g.add((tech_file_evict, CORE.mitigates, att_t1547))
g.add((tech_file_evict, CORE.mitigates, att_t1486))

tech_net_filter = get_or_create(
    "Inbound Traffic Filtering (D3-ITF)", CORE.DefensiveTechniques
)
g.add((tech_net_filter, CORE.enabledByDefensiveTactic, tactic_isolate))
g.add((tech_net_filter, CORE.mitigates, att_t1486))

# 3. Catálogo de Ações Decompostas (SRL)
acoes = [
    {
        "id": "Action_01_Collect",
        "frase": "Collect diagnostic and contextual information about the incident",
        "verbo": "Collect",
        "Target": ["diagnostic information", "contextual information"],
        "phase": phases["DetectionAnalysis"],
        "tech": tech_sam,
    },
    {
        "id": "Action_02_Analyze",
        "frase": "Analyze collected evidence to identify the security incident",
        "verbo": "Analyze",
        "Target": ["collected evidence"],
        "Purpose": ["identify the security incident"],
        "phase": phases["DetectionAnalysis"],
        "tech": tech_sam,
    },
    {
        "id": "Action_04_Check",
        "frase": "Check for malicious scripts at operating system startup on the target device",
        "verbo": "Check",
        "Target": ["malicious scripts"],
        "Temporal": ["operating system startup"],
        "Where": ["target device"],
        "phase": phases["DetectionAnalysis"],
        "tech": tech_sam,
    },
    {
        "id": "Action_05_Remove",
        "frase": "Remove malicious scripts from operating system startup on the target device",
        "verbo": "Remove",
        "Target": ["malicious scripts"],
        "Temporal": ["operating system startup"],
        "Where": ["target device"],
        "phase": phases["EradicationRecovery"],
        "tech": tech_file_evict,
    },
    {
        "id": "Action_08_Enable",
        "frase": "Enable the host firewall on the affected device",
        "verbo": "Enable",
        "Target": ["host firewall"],
        "Where": ["affected device"],
        "phase": phases["Containment"],
        "tech": tech_net_filter,
    },
    {
        "id": "Action_11_Communicate",
        "frase": "Communicate the incident resolution to CAIS",
        "verbo": "Communicate",
        "Target": ["incident resolution"],
        "Benefactive": ["CAIS"],
        "phase": phases["PostIncidentActivity"],
    },
]

ROLE_PROPS = {
    "Target": (CORE.Target, CORE.hasTarget),
    "Where": (CORE.Where, CORE.hasWhere),
    "Temporal": (CORE.Temporal, CORE.hasTemporal),
    "Benefactive": (CORE.Benefactive, CORE.hasBenefactive),
    "Purpose": (CORE.Purpose, CORE.hasPurpose),
    "How": (CORE.How, CORE.hasHow),
}

for item in acoes:
    verbo_cls = ACT[item["verbo"]]
    if (verbo_cls, RDF.type, OWL.Class) not in g:
        g.add((verbo_cls, RDF.type, OWL.Class))
        g.add((verbo_cls, RDFS.subClassOf, CORE.ActionResponse))
        g.add((verbo_cls, RDFS.label, Literal(item["verbo"], lang="en")))

    act_uri = INST[item["id"]]
    g.add((act_uri, RDF.type, verbo_cls))
    g.add((act_uri, RDF.type, OWL.NamedIndividual))
    g.add((act_uri, RDFS.label, Literal(item["frase"], lang="en")))
    g.add((act_uri, CORE.belongsToPhase, item["phase"]))

    if "tech" in item:
        g.add((act_uri, CORE.basedOn, item["tech"]))

    for role_key, (role_cls, role_prop) in ROLE_PROPS.items():
        for val in item.get(role_key, []):
            ent = get_or_create(val, role_cls)
            g.add((act_uri, role_prop, ent))

out = Path("cirao_actions/cirao_actions.ttl")
out.parent.mkdir(parents=True, exist_ok=True)
g.serialize(destination=str(out), format="turtle")
print(f"Catálogo salvo em {out} ({len(g)} triplas)")
