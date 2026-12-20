FROM node:latest
COPY server.js /app/server.js
USER 10001:10001
CMD ["node", "/app/server.js"]
