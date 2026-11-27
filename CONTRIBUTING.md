# Contributing to CyberAI

Thank you for your interest in contributing to **CyberAI**.

## Getting Started

1. Fork the repository and create a feature branch:
   ```bash
   git checkout -b feat/your-feature-name
   ```
2. Follow the setup instructions in [README.md](README.md) to install backend and frontend dependencies.
3. Copy `.env.example` to `backend/.env` and configure any needed API keys.

## Code Guidelines

- **Python (`backend/`)**: Keep functions focused and modular, preserve existing API schemas, and avoid hardcoding local filesystem paths or secrets.
- **TypeScript / React (`src/`)**: Keep UI components responsive, use Tailwind/theme tokens consistently, and ensure `npm run build` succeeds without errors.
- **Security**: Never commit API keys, `.env` files, `keys.txt`, SQLite databases, or biometric descriptors.

## Running Checks Before Opening a PR

```bash
# Frontend production build
npm run build

# Backend unit tests (lightweight, no ML weights required)
python -m unittest discover -s backend/tests -p "test_unit.py" -v

# Backend artifact verification & integration tests (requires model weights)
python backend/verify_startup.py
python backend/tests/test_integration.py
```

## Pull Request Process

- Describe the motivation, changes made, and how you verified them.
- Keep pull requests focused on a single feature or bug fix.
