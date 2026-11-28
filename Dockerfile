FROM node:24-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY frontend ./frontend
RUN npm run build

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package*.json ./
RUN npm ci --omit=dev
COPY backend/src ./backend/src
COPY db/migrations ./db/migrations
COPY db/seed.js ./db/seed.js
COPY --from=build /app/frontend/dist ./frontend/dist
USER node
CMD ["sh", "-c", "npm run db:setup && exec node backend/src/server.js"]
