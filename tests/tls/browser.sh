#!/bin/sh
set -eu
# Confiance limitée au HOME éphémère de ce conteneur, jamais au poste utilisateur.
export HOME=/tmp/ztc-browser
mkdir -p "$HOME/.pki/nssdb"
certutil -N -d "sql:$HOME/.pki/nssdb" --empty-password
certutil -A -d "sql:$HOME/.pki/nssdb" -n ztc-recipe-ca -t 'C,,' -i /run/ztc/trust/ca.pem
node /suite/browser.mjs
