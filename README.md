# CIRAO — Cybersecurity Incident Response Action Ontology

Repositório contendo os módulos ontológicos e os scripts de consulta e simulação da **Cybersecurity Incident Response Action Ontology (CIRAO)**. 

A CIRAO é uma ontologia de aplicação desenvolvida para padronizar a representação semântica de ações de resposta a incidentes de cibersegurança, mitigando ambiguidades e redundâncias na criação, recuperação e reúso de *playbooks. Sua modelagem integra princípios de *Semantic Role Labeling* (SRL) com frameworks consolidados da área, incluindo **NIST CSF**, **MITRE ATT&CK** e **MITRE D3FEND**.

---

## 📁 Estrutura do Repositório

### Diretórios da Ontologia
* **`core/`**: Contém a base conceitual da CIRAO (classes centrais como `ActionResponse`, papéis semânticos como `Target`, `Where` e `How`, fases do NIST CSF e propriedades de objeto).
* **`cirao_actions/`**: Módulos e instâncias referentes às ações defensivas normalizadas, mecanismos de execução e mapeamentos com contramedidas (MITRE D3FEND).
* **`cirao_incidents/`**: Módulos e cenários de incidentes modelados (como ataques de *ransomware* e suas respectivas técnicas ofensivas mapeadas no MITRE ATT&CK).
* **`catalog-v001.xml`**: Arquivo de catálogo XML (gerado pelo Protégé) responsável por mapear e resolver as IRIs locais entre os módulos importados da ontologia.

### Scripts e Dados
* **`query_cirao.py`**: Script principal para carregar a ontologia e executar consultas **SPARQL** (validando as *Competency Questions* da CIRAO).
* **`get_actions_by_incident.py`**: Script utilitário que consulta e filtra ações de resposta candidatas associadas a um incidente ou TTP específico.
* **`simulate_analyst_playbook.py`**: Simula o fluxo de trabalho de um analista de segurança na construção guiada de um plano de resposta (seleção de ação, alvo e ambiente/mecanismo).
* **`script.py`**: Script auxiliar para manipulação, teste ou extração de triplas/dados da ontologia.
* **`selected_playbook.json`**: Arquivo estruturado em JSON contendo um *playbook* resultante da seleção/simulação de ações via ontologia.
* **`LICENSE`**: Arquivo contendo os termos de licença de uso e distribuição do projeto.

---

## 🚀 Como Executar

1. Certifique-se de ter o Python 3 instalado, juntamente com as bibliotecas de manipulação de ontologias/RDF utilizadas nos scripts (ex.: `rdflib` ou `owlready2`).
2. Execute os scripts diretamente pelo terminal a partir da raiz do projeto:

```bash
# Consultar ações recomendadas para um incidente
python get_actions_by_incident.py

# Executar consultas SPARQL gerais na ontologia
python query_cirao.py

# Simular a montagem de um playbook pelo analista
python simulate_analyst_playbook.py
    
