# matematica-frontend

Tela de login do **Matemática do Zero**. Este repositório não contém senha nem conteúdo das aulas: o dashboard é buscado no backend somente depois do login.

## Configurar
1. Suba o `matematica-backend` primeiro e copie a URL dele.
2. Edite `config.js`:
   ```js
   window.API_URL = 'https://SUA-API.onrender.com';
   ```
3. No backend, defina `ALLOWED_ORIGIN=https://SEU-USUARIO.github.io` (só a origem, sem `/nome-do-repo`).

## Publicar no GitHub Pages
*Settings → Pages → Deploy from a branch → `main` / `(root)`*. O site fica em `https://SEU-USUARIO.github.io/NOME-DO-REPO/`.

## Testar localmente
```bash
python3 -m http.server 8080   # abra http://localhost:8080 (com o backend rodando)
```
Se usar outra porta, ajuste `ALLOWED_ORIGIN` no backend.

## Segurança
A sessão fica em `sessionStorage` (some ao fechar a aba) e expira sozinha. O GitHub Pages não permite definir cabeçalhos HTTP como CSP; a proteção real está no backend.
