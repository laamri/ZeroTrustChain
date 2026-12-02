.PHONY: contracts-check contracts-vectors

## Valide schémas, exemples, OpenAPI, propriété des routes et vecteurs crypto
contracts-check:
	python3 tools/contracts/validate.py

## Régénère les vecteurs et clés TEST-ONLY (les enveloppes RSA changent)
contracts-vectors:
	python3 tools/contracts/gen_vectors.py --force
	python3 tools/contracts/validate.py
