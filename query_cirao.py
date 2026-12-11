from pathlib import Path
from rdflib import Graph

# ==============================================================================
# 1. INICIALIZAÇÃO E CARREGAMENTO DO GRAFO (TBox + ABox)
# ==============================================================================
g = Graph()
base_dir = Path(__file__).parent

ttl_files = [
    "core/gufo.ttl",
    "core/cirao_core.ttl",
    "cirao_actions/cirao_actions.ttl",
    "cirao_incidents/cirao_incidents.ttl",
]

for ttl_file in ttl_files:
    path = base_dir / ttl_file
    if path.exists():
        g.parse(path, format="turtle")

PREFIXES = """
PREFIX inc: <https://purl.org/cirao/incidents#>
PREFIX act: <https://purl.org/cirao/actions#>
PREFIX core: <https://purl.org/cirao/core#>
PREFIX mitre: <https://purl.org/cirao/mitre#>
PREFIX owl: <http://www.w3.org/2002/07/owl#>
PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
"""

NIST_ORDER = {
    "Preparation": 1,
    "Detection and Analysis": 2,
    "Containment": 3,
    "Eradication": 4,
    "Recovery": 5,
    "Post-Incident Activity": 6,
}


def print_table(title: str, headers: list[str], rows: list[list[str]]):
    print(f"\n=== {title} ===")
    if not rows:
        print("  (Nenhum resultado encontrado)")
        return

    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    sep_top = "┌─" + "─┬─".join("─" * w for w in widths) + "─┐"
    sep_mid = "├─" + "─┼─".join("─" * w for w in widths) + "─┤"
    sep_bot = "└─" + "─┴─".join("─" * w for w in widths) + "─┘"

    def fmt_row(vals):
        return "│ " + " │ ".join(vals[i].ljust(widths[i]) for i in range(len(widths))) + " │"

    print(sep_top)
    print(fmt_row(headers))
    print(sep_mid)
    for row in rows:
        print(fmt_row(row))
    print(sep_bot)


# ==============================================================================
# CQ1: Which response actions were defined for incident I?
# ==============================================================================
def cq1_actions_for_incident(incident_ref: str = "inc:BotnetIncident"):
    query = PREFIXES + f"""
    SELECT DISTINCT ?acaoLabel ?faseLabel
    WHERE {{
        {incident_ref} (rdf:type/rdfs:subClassOf*)|rdfs:subClassOf* ?classeIncidente .

        ?classeIncidente rdfs:subClassOf ?restricao .
        ?restricao a owl:Restriction ;
                   owl:onProperty ?prop ;
                   owl:someValuesFrom ?acao .
        FILTER(?prop IN (core:hasAction, core:addressesIncident))

        ?acao rdfs:label ?aLbl .
        BIND(STR(?aLbl) AS ?acaoLabel)

        OPTIONAL {{
            ?acao core:belongsToPhase ?fase .
            ?fase rdfs:label ?fLbl .
            BIND(STR(?fLbl) AS ?faseLabel)
        }}
    }}
    """
    raw = []
    for r in g.query(query):
        fase = str(r.faseLabel) if r.faseLabel else "Sem fase"
        raw.append((NIST_ORDER.get(fase, 99), fase, str(r.acaoLabel)))

    raw.sort(key=lambda x: (x[0], x[2]))
    rows = [[f"{idx:02d}", acao, fase] for idx, (_, fase, acao) in enumerate(raw, start=1)]
    print_table(
        f"CQ1: Which response actions were defined for incident '{incident_ref}'?",
        ["#", "Action (act:*)", "NIST SP 800-61 Phase"],
        rows,
    )


# ==============================================================================
# CQ2: What is the type of action A?
# ==============================================================================
def cq2_types_of_all_actions():
    query = PREFIXES + """
    SELECT DISTINCT ?acaoLabel ?faseLabel ?d3fendLabel
    WHERE {
        ?acao rdfs:subClassOf core:ActionResponse ;
              rdfs:label ?aLbl .
        BIND(STR(?aLbl) AS ?acaoLabel)

        OPTIONAL {
            ?acao core:belongsToPhase ?fase .
            ?fase rdfs:label ?fLbl .
            BIND(STR(?fLbl) AS ?faseLabel)
        }
        OPTIONAL {
            ?acao core:basedOn ?d3f .
            ?d3f rdfs:label ?dLbl .
            BIND(STR(?dLbl) AS ?d3fendLabel)
        }
    }
    """
    raw = []
    for r in g.query(query):
        fase = str(r.faseLabel) if r.faseLabel else "-"
        d3f = str(r.d3fendLabel) if r.d3fendLabel else "Operacional / Gestão"
        raw.append((NIST_ORDER.get(fase, 99), str(r.acaoLabel), "ActionResponse", fase, d3f))

    raw.sort(key=lambda x: (x[0], x[1]))
    rows = [[acao, sup, fase, d3f] for _, acao, sup, fase, d3f in raw]
    print_table(
        "CQ2: What is the type (NIST Phase & D3FEND) of each action A?",
        ["Action", "Superclass", "NIST Phase", "MITRE D3FEND Technique"],
        rows,
    )


# ==============================================================================
# CQ3: Which input parameters does action A require?
# ==============================================================================
def cq3_action_parameters(actions: list[str]):
    rows = []
    for action_ref in actions:
        query = PREFIXES + f"""
        SELECT DISTINCT ?acaoLabel ?papel ?paramLabel
        WHERE {{
            VALUES ?prop {{ core:hasTarget core:hasWhere core:hasHow core:hasPurpose core:hasBenefactive core:hasTemporal }}
            {action_ref} rdfs:label ?aLbl ;
                          ?prop ?param .

            BIND(STR(?aLbl) AS ?acaoLabel)
            BIND(STRAFTER(STR(?prop), "#") AS ?papel)

            ?param rdfs:label ?pLbl .
            BIND(STR(?pLbl) AS ?paramLabel)
        }}
        ORDER BY ?papel ?paramLabel
        """
        for r in g.query(query):
            rows.append([str(r.acaoLabel), str(r.papel), str(r.paramLabel)])

    print_table(
        "CQ3: Which input parameters (SRL Roles) does action A require?",
        ["Action", "SRL Property", "Parameter Value"],
        rows,
    )


# ==============================================================================
# CQ4: What actions can be adopted for a botnet incident response plan?
# ==============================================================================
def cq4_botnet_response_plan():
    query = PREFIXES + """
    SELECT DISTINCT ?acaoLabel ?faseLabel ?d3fendLabel ?attackLabel
    WHERE {
        ?attTech core:classifiedUnder ?alvoIncidente ;
                 rdfs:label ?attLbl .
        ?alvoIncidente (rdf:type/rdfs:subClassOf*)|rdfs:subClassOf* inc:BotnetIncident .
        BIND(STR(?attLbl) AS ?attackLabel)

        ?d3fTech core:mitigates ?attTech ;
                 rdfs:label ?d3fLbl .
        BIND(STR(?d3fLbl) AS ?d3fendLabel)

        ?acao core:basedOn ?d3fTech ;
              rdfs:label ?actLbl .
        BIND(STR(?actLbl) AS ?acaoLabel)

        OPTIONAL {
            ?acao core:belongsToPhase ?fase .
            ?fase rdfs:label ?fLbl .
            BIND(STR(?fLbl) AS ?faseLabel)
        }
    }
    """
    raw = []
    for r in g.query(query):
        fase = str(r.faseLabel) if r.faseLabel else "-"
        raw.append((
            NIST_ORDER.get(fase, 99),
            str(r.acaoLabel),
            fase,
            str(r.d3fendLabel),
            str(r.attackLabel),
        ))

    raw.sort(key=lambda x: (x[0], x[1]))
    rows = [[acao, fase, d3f, att] for _, acao, fase, d3f, att in raw]
    print_table(
        "CQ4: What actions can be adopted for a botnet incident response plan?",
        ["Action", "NIST Phase", "D3FEND Mitigation", "Mitigates ATT&CK Technique"],
        rows,
    )


if __name__ == "__main__":
    print(f"Grafo CIRAO carregado com sucesso ({len(g)} triplas).")
    cq1_actions_for_incident("inc:BotnetIncident")
    cq2_types_of_all_actions()
    cq3_action_parameters(["act:Block", "act:Remove", "act:Communicate"])
    cq4_botnet_response_plan()