# ProveIt-SAST Node.js Application Sandbox
FROM node:18-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    git \
    curl \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r proveit && useradd -r -g proveit -u 1000 proveit

WORKDIR /app

# Copy application
COPY . .

# Install Node.js dependencies
RUN npm install --production 2>/dev/null || true

# Switch to non-root user
USER proveit

# Expose application port
EXPOSE 3000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:3000/health || exit 1

CMD ["node", "app.js"]