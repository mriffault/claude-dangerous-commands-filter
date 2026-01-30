FROM node:20-alpine

WORKDIR /app

# Copy validation scripts
COPY validate-command-improved.js .
COPY test-validation.js .

# Make scripts executable
RUN chmod +x validate-command-improved.js test-validation.js

# Default command runs tests
CMD ["node", "test-validation.js"]
