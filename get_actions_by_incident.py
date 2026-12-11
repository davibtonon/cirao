from pathlib import Path
from rdflib import Graph

# 1. Carrega todos os módulos da ontologia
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
    else:
        print(f"Aviso: {path} não encontrado.")


def get_recommended_actions(incident_uri_name: str):
    """
    Dado o nome de uma classe de incidente (ex: 'BotnetIncident')
    ou de um cenário/indivíduo (ex: 'BotnetClientCPD_Andromeda'),
    retorna todas as ações recomendadas e seus argumentos semânticos.
    """
    query = f"""
    PREFIX inc: <https://purl.org/cirao/incidents#>
    PREFIX act: <https://purl.org/cirao/actions#>
    PREFIX core: <https://purl.org/cirao/core#>
    PREFIX owl: <http://www.w3.org/2002/07/owl#>
    PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>

    SELECT DISTINCT ?acaoLabel ?origem
           (GROUP_CONCAT(DISTINCT STR(?tLbl); separator=", ") AS ?Targets)
           (GROUP_CONCAT(DISTINCT STR(?wLbl); separator=", ") AS ?Wheres)
           (GROUP_CONCAT(DISTINCT STR(?hLbl); separator=", ") AS ?Hows)
           (GROUP_CONCAT(DISTINCT STR(?pLbl); separator=", ") AS ?Purposes)
           (GROUP_CONCAT(DISTINCT STR(?bLbl); separator=", ") AS ?Benefactives)
    WHERE {{
        # Resolve tanto se o parâmetro for uma classe (inc:BotnetIncident)
        # quanto se for uma instância tipada (ex: scen:BotnetClientCPD_Andromeda)
        VALUES ?alvo {{ inc:{incident_uri_name} }}
        ?alvo (rdf:type/rdfs:subClassOf*)|rdfs:subClassOf* ?classeIncidente .

        {{
            # CAMINHO 1: Ações vinculadas diretamente via restrição 'some'
            ?classeIncidente rdfs:subClassOf ?restricao .
            ?restricao a owl:Restriction ;
                       owl:onProperty ?prop ;
                       owl:someValuesFrom ?acao .
            FILTER(?prop IN (core:hasAction, core:addressesIncident))
            BIND("Restrição OWL (some)" AS ?origem)
        }}
        UNION
        {{
            # CAMINHO 2: Ações inferidas via cadeia ATT&CK -> D3FEND -> Action
            ?attTech core:classifiedUnder ?classeIncidente .
            ?d3fTech core:mitigates ?attTech .
            ?acao core:basedOn ?d3fTech .
            BIND("Inferência ATT&CK/D3FEND" AS ?origem)
        }}

        ?acao rdfs:label ?aLbl .
        BIND(STR(?aLbl) AS ?acaoLabel)

        # Papéis semânticos (SRL) da ação
        OPTIONAL {{ ?acao core:hasTarget ?t . ?t rdfs:label ?tLbl . }}
        OPTIONAL {{ ?acao core:hasWhere ?w . ?w rdfs:label ?wLbl . }}
        OPTIONAL {{ ?acao core:hasHow ?h . ?h rdfs:label ?hLbl . }}
        OPTIONAL {{ ?acao core:hasPurpose ?p . ?p rdfs:label ?pLbl . }}
        OPTIONAL {{ ?acao core:hasBenefactive ?b . ?b rdfs:label ?bLbl . }}
    }}
    GROUP BY ?acaoLabel ?origem
    ORDER BY ?acaoLabel ?origem
    """

    print(f"\n=== Ações Recomendadas para: {incident_uri_name} ===")
    rows = list(g.query(query))
    if not rows:
        print("Nenhuma ação encontrada. Verifique o nome do incidente ou as propriedades.")
        return

    for r in rows:
        print(
            f"  - {str(r.acaoLabel):<12} [{str(r.origem):<24}] | "
            f"Target: {str(r.Targets) or '-':<24} | "
            f"Where: {str(r.Wheres) or '-':<22} | "
            f"How: {str(r.Hows) or '-':<12} | "
            f"Purpose: {str(r.Purposes) or '-'}"
        )


if __name__ == "__main__":
    get_recommended_actions("BotnetIncident")