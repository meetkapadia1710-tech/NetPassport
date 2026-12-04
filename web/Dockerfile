FROM node:24-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build \
    && mkdir -p node_modules/.vite-temp \
    && chown node:node node_modules/.vite-temp
USER node
CMD ["npm", "run", "preview"]
