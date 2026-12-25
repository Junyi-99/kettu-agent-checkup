#!/bin/sh
# Copies @kettuai/plugin-api, which is not on npm, from the Kettu repository into node_modules.
set -e
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone -q --depth 1 --filter=blob:none --sparse --branch v0.1.98 https://github.com/KettuAI/Kettu.git "$tmp/kettu"
git -C "$tmp/kettu" sparse-checkout set packages/plugin-api
rm -rf node_modules/@kettuai/plugin-api
mkdir -p node_modules/@kettuai
cp -R "$tmp/kettu/packages/plugin-api" node_modules/@kettuai/plugin-api
echo "Copied @kettuai/plugin-api"
