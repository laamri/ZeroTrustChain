"""US-060: index declared requirements without inferring validation from Jira Done."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def identifiers(text):
    found = set()
    for family, start, end_family, end in re.findall(r'\b([FNT])(\d{2})\s*[-à]\s*([FNT]?)(\d{2})\b', text):
        if not end_family or family == end_family:
            found.update(f'{family}{i:02}' for i in range(int(start), int(end)+1))
    found.update(re.findall(r'\b[FNT]\d{2}\b', text))
    return found


def generate():
    source = json.loads((ROOT/'Docs/acceptance/story-references.json').read_text(encoding='utf-8'))
    rows=[]
    revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    for family,count in [('F',12),('N',8),('T',14)]:
        for i in range(1,count+1):
            code=f'{family}{i:02}'
            candidates=[]
            for story in source['stories']:
                us=re.search(r'US-\d{3}',story['summary'])
                if code not in identifiers(story['traceability'] or '') or not us:
                    continue
                folder=ROOT/'Docs/evidence'/us[0]
                proof=folder/'README.md'
                if not proof.exists(): proof=folder/'demarrage.md'
                candidate={'story':us[0],'jira':story['key'],'jira_status':story['status'],
                           'proof':None,'proof_sha256':None,'proof_commit':None}
                if proof.exists():
                    relative=proof.relative_to(ROOT).as_posix()
                    candidate.update(proof=relative,proof_sha256=hashlib.sha256(proof.read_bytes()).hexdigest(),
                        proof_commit=subprocess.check_output(['git','log','-1','--format=%H','--',relative],cwd=ROOT,text=True).strip())
                candidates.append(candidate)
            blockers=['CdC de reference non fourni : libelle et correspondance du test a confirmer']
            if code in {'F01','F06','N04'}:
                blockers.append('SCRUM-75 ouvert : substitution possible lors de la premiere liaison de gouvernance')
            if code in {'N05','N06','N07'}:
                blockers.append('Recette multi-hotes / resilience / mesures non realisees (US-049/053/054)')
            rows.append({'id':code,'label':None,'status':'non valide' if not any(c['proof'] for c in candidates) else 'partiel',
                         'reason':'; '.join(blockers),'declared_story_references':candidates})
    result={'revision_of_inventory':revision,'reference_cdc':None,
            'warning':'Matrice preparatoire : libelles non disponibles, liens declares par Jira, aucune exigence certifiee.',
            'requirements':rows}
    path=ROOT/'Docs/acceptance/matrix.json'
    path.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    lines=['# Matrice de recette — US-060','','**Préparatoire : CdC de référence manquant.** Les identifiants proviennent des références Jira archivées, pas de libellés reconstruits. Chaque lien est une piste de preuve déclarée ; une story Done ne signifie pas que toute son exigence est validée. Aucun T01–T14 n’est déclaré exécuté par déduction.','',
           '[Données structurées](matrix.json) · [Références des stories](story-references.json)','','| ID | Statut | Stories et preuves déclarées | Manque / limite |','|---|---|---|---|']
    for row in rows:
        references=[]
        for c in row['declared_story_references']:
            references.append(f"[{c['story']}](../../{c['proof']})" if c['proof'] else c['story']+' (preuve absente)')
        lines.append(f"| {row['id']} | {row['status']} | {', '.join(references) or 'Aucune correspondance explicite retrouvee'} | {row['reason']} |")
    lines+=['','## Conditions de validation','',
            'Importer le CdC autorisé et sa révision, renseigner chaque libellé exact et le résultat attendu/observé des tests T01–T14. Pour la restauration, consulter US-047 ; pour les avis de faux IOC, US-044/045. Leur correspondance à un numéro T précis reste à confirmer depuis le CdC. Lire chaque rapport source pour sa révision testée, ses transactions et ses simulations ; le commit du fichier de preuve est une provenance documentaire, pas une nouvelle exécution.', '',
            'SCRUM-75 reste ouvert : la première liaison de gouvernance ne peut pas être présentée comme sûre. SCRUM-74 (course de stockage Windows), SCRUM-77 (fermeture SQLite Windows) et SCRUM-76 (correctif intégré, revue encore ouverte) restent à suivre dans le bilan. Les mesures US-054 et pannes multi-hôtes US-053 n’ont pas de preuve livrée. Le dossier ne constitue donc pas une recette finale validée.', '',
            'Avant diffusion, effectuer le scan de secrets existant, inspecter les pièces retenues et anonymiser les données propres au laboratoire. Les liens ci-dessus ciblent les dossiers sources ; aucune archive privée ni configuration opérateur n’est copiée ici. La relecture indépendante et la vérification de chaque pièce restent ouvertes.','']
    (ROOT/'Docs/acceptance/README.md').write_text('\n'.join(lines),encoding='utf-8')
    print(f'{len(rows)} requirements/tests indexed; no automatic validation claim')


if __name__=='__main__': generate()
