# cdxgen in "cbom" mode: configuration files (nginx, OpenSSL, IPsec, VPN ...), keys,
# certificates and code in more languages. Versions are fixed by package-lock.json.
FROM node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
WORKDIR /cdxgen
COPY package.json package-lock.json ./
# No install scripts and no optional add-ons: only what is needed to read files.
RUN npm ci --omit=dev --omit=optional --ignore-scripts --no-audit --no-fund && npm cache clean --force
ENV CDXGEN_NO_PROGRESS=1 HOME=/tmp
