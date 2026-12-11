import json
from pathlib import Path
from rdflib import Graph

# ==============================================================================
# 1. CARREGAMENTO DA ONTOLOGIA CIRAO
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
PREFIX owl: <http://www.w3.org/2002/07/owl#>
PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
"""

# Ordem lógica das fases NIST SP 800-61 para exibição
NIST_PHASE_ORDER = {
    "Preparation": 1,
    "Detection and Analysis": 2,
    "Containment": 3,
    "Eradication": 4,
    "Recovery": 5,
    "Post-Incident Activity": 6,
}


# ==============================================================================
# 2. CONSULTA SPARQL + MONTAGEM DA AÇÃO COMPLETA (LINEARIZAÇÃO SRL)
# ==============================================================================
def fetch_and_assemble_actions(incident_ref: str = "inc:BotnetIncident") -> list[dict]:
    query = PREFIXES + f"""
    SELECT DISTINCT ?acao ?acaoLabel ?faseLabel ?d3fendLabel
                    ?targetLabel ?whereLabel ?howLabel ?purposeLabel ?benefactiveLabel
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
        OPTIONAL {{
            ?acao core:basedOn ?d3f .
            ?d3f rdfs:label ?dLbl .
            BIND(STR(?dLbl) AS ?d3fendLabel)
        }}
        OPTIONAL {{ ?acao core:hasTarget ?t . ?t rdfs:label ?tLbl . BIND(STR(?tLbl) AS ?targetLabel) }}
        OPTIONAL {{ ?acao core:hasWhere ?w . ?w rdfs:label ?wLbl . BIND(STR(?wLbl) AS ?whereLabel) }}
        OPTIONAL {{ ?acao core:hasHow ?h . ?h rdfs:label ?hLbl . BIND(STR(?hLbl) AS ?howLabel) }}
        OPTIONAL {{ ?acao core:hasPurpose ?p . ?p rdfs:label ?pLbl . BIND(STR(?pLbl) AS ?purposeLabel) }}
        OPTIONAL {{ ?acao core:hasBenefactive ?b . ?b rdfs:label ?bLbl . BIND(STR(?bLbl) AS ?benefactiveLabel) }}
    }}
    """

    rows = list(g.query(query))
    assembled_actions = []
    seen_sentences = set()

    for r in rows:
        verb = str(r.acaoLabel)
        target = str(r.targetLabel) if r.targetLabel else ""
        where = str(r.whereLabel) if r.whereLabel else ""
        how = str(r.howLabel) if r.howLabel else ""
        purpose = str(r.purposeLabel) if r.purposeLabel else ""
        benefactive = str(r.benefactiveLabel) if r.benefactiveLabel else ""
        phase = str(r.faseLabel) if r.faseLabel else "Unassigned"
        d3fend = str(r.d3fendLabel) if r.d3fendLabel else "-"

        # Montagem da frase completa seguindo o padrão SRL:
        # [Action] + [Target] + (at/in [Where]) + (using [How]) + (to [Benefactive]) + ([Purpose])
        parts = [verb]
        if target:
            parts.append(target)
        if where:
            parts.append(f"at {where}")
        if how:
            parts.append(f"using {how}")
        if benefactive:
            parts.append(f"to {benefactive}")
        if purpose:
            # Evita duplicar "to" se o label já começar com "To "
            clean_purpose = purpose[0].lower() + purpose[1:]
            parts.append(f"({clean_purpose})")

        full_sentence = " ".join(parts)

        # Evita duplicatas exatas
        if full_sentence in seen_sentences:
            continue
        seen_sentences.add(full_sentence)

        assembled_actions.append({
            "action_uri": str(r.acao),
            "verb": verb,
            "phase": phase,
            "phase_rank": NIST_PHASE_ORDER.get(phase, 99),
            "d3fend": d3fend,
            "sentence": full_sentence,
            "parameters": {
                "target": target or None,
                "where": where or None,
                "how": how or None,
                "purpose": purpose or None,
                "benefactive": benefactive or None,
            },
        })

    # Ordena pela sequência do ciclo de vida NIST SP 800-61 e depois alfabeticamente
    assembled_actions.sort(key=lambda x: (x["phase_rank"], x["sentence"]))
    return assembled_actions


# ==============================================================================
# 3. SIMULAÇÃO INTERATIVA DO ANALISTA
# ==============================================================================
def run_analyst_simulation():
    incident = "inc:BotnetIncident"
    print("=" * 85)
    print(f"SISTEMA DE APOIO À RESPOSTA A INCIDENTES (CIRAO)")
    print(f"Incidente selecionado: {incident} (Avalanche Andromeda Botnet)")
    print("=" * 85)

    candidates = fetch_and_assemble_actions(incident)

    if not candidates:
        print("Nenhuma ação encontrada para este incidente.")
        return

    print("\nAções completas montadas a partir da ontologia:\n")
    current_phase = None
    for idx, item in enumerate(candidates, start=1):
        if item["phase"] != current_phase:
            current_phase = item["phase"]
            print(f"--- Fase NIST: {current_phase} ---")
        print(f"  [{idx:02d}] {item['sentence']}  [D3FEND: {item['d3fend']}]")

    print("\n" + "-" * 85)
    choice = input(
        "Digite os números das ações para montar o playbook (ex: 1,3,5,8) ou 'all' para todas: "
    ).strip()

    if choice.lower() == "all":
        selected = candidates
    else:
        indices = []
        for token in choice.split(","):
            token = token.strip()
            if token.isdigit():
                num = int(token)
                if 1 <= num <= len(candidates):
                    indices.append(num - 1)
        selected = [candidates[i] for i in indices]

    print("\n" + "=" * 85)
    print(f"PLAYBOOK GERADO ({len(selected)} ações selecionadas pelo analista):")
    print("=" * 85)
    for step, act in enumerate(selected, start=1):
        print(f"  Passo {step:02d} [{act['phase']}]: {act['sentence']}")

    # Exporta o playbook selecionado em JSON estruturado
    playbook_output = {
        "incident": incident,
        "total_steps": len(selected),
        "steps": [
            {
                "step": i,
                "phase": a["phase"],
                "description": a["sentence"],
                "d3fend_technique": a["d3fend"],
                "srl_arguments": a["parameters"],
            }
            for i, a in enumerate(selected, start=1)
        ],
    }

    output_file = base_dir / "selected_playbook.json"
    output_file.write_text(json.dumps(playbook_output, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nPlaybook salvo em: {output_file}")


if __name__ == "__main__":
    run_analyst_simulation()