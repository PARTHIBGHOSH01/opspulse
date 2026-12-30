FROM node:22-bookworm-slim
WORKDIR /app
COPY . .
EXPOSE 8000
CMD ["node","server.mjs"]
