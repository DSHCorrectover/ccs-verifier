FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json* cli.mjs propcheck.mjs ./
RUN npm install --omit=dev --ignore-scripts && npm cache clean --force
ENTRYPOINT ["node", "cli.mjs"]
