FROM node:20-alpine

# Instalar dependencias del sistema necesarias para Puppeteer/Cheerio/PDFKit si aplica en el futuro
RUN apk add --no-cache \
      chromium \
      nss \
      freetype \
      harfbuzz \
      ca-certificates \
      ttf-freefont

ENV PUPPETEER_SKIP_CHROMIUM_DOWNLOAD=true \
    PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium-browser

WORKDIR /app

# Instalar dependencias del proyecto
COPY package*.json ./
RUN npm ci --only=production

# Copiar código fuente
COPY . .

# Crear carpeta de reportes por seguridad
RUN mkdir -p reports && chown -R node:node /app

USER node

EXPOSE 3000

CMD ["node", "server.js"]
