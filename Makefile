.PHONY: contracts-check contracts-vectors roles-matrix registry-build registry-test registry-demo

## Valide schémas, exemples, OpenAPI, propriété des routes et vecteurs crypto
contracts-check:
	python3 tools/contracts/validate.py

## Régénère la matrice des rôles (role-matrix.v1.json + .md) depuis les x-roles OpenAPI (US-009)
roles-matrix:
	python3 tools/contracts/gen_role_matrix.py

## Régénère les vecteurs et clés TEST-ONLY (les enveloppes RSA changent)
contracts-vectors:
	python3 tools/contracts/gen_vectors.py --force
	python3 tools/contracts/validate.py

## Compile le registre Solidity et exporte son ABI (US-007)
registry-build:
	npm --prefix contracts run compile

## Teste les droits, doublons, transitions et la cohérence de l'ABI
registry-test:
	npm --prefix contracts test

## Démonstration locale admission / suspension / réactivation
registry-demo:
	npm --prefix contracts run demo
