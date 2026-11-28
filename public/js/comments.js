// Comments section with login / sign-up.
// Works on any page that contains the comments markup; the page name comes from
// the section's data-page attribute, e.g. <section class="comments" data-page="index2">.

const section = document.querySelector(".comments[data-page]");
if (section) initComments(section);

function initComments(section) {
  const PAGE = section.dataset.page;
  const $ = (id) => section.querySelector(`#${id}`);

  const list = $("comment-list");
  const count = $("comment-count");
  const form = $("comment-form");
  const status = $("form-status");
  const authForm = $("auth-form");
  const authTitle = $("auth-title");
  const authSubmit = $("auth-submit");
  const authToggle = $("auth-toggle");
  const authStatus = $("auth-status");
  const whoami = $("whoami");
  const dateFormat = new Intl.DateTimeFormat("fr-CA", { dateStyle: "long", timeStyle: "short" });
  let registering = false;

  // ----- helpers -----
  async function api(path, body) {
    const res = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? {} : { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Erreur du serveur.");
    return data;
  }

  function setStatus(el, text, isError = false) {
    el.textContent = text;
    el.classList.toggle("error", isError);
  }

  function showMessage(text) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = text;
    list.replaceChildren(li);
  }

  // ----- comment list -----
  function renderComment(c) {
    const li = document.createElement("li");
    li.className = "comment";
    const header = document.createElement("header");
    const author = document.createElement("span");
    author.className = "author";
    author.textContent = c.name;
    const time = document.createElement("time");
    time.dateTime = c.created_at;
    time.textContent = dateFormat.format(new Date(c.created_at));
    const body = document.createElement("p");
    body.textContent = c.message;
    header.append(author, time);
    li.append(header, body);
    return li;
  }

  function updateCount() {
    const n = list.querySelectorAll(".comment").length;
    count.textContent = n ? `(${n})` : "";
    if (!n) showMessage("Aucun commentaire pour l’instant. Soyez le premier!");
  }

  async function loadComments() {
    try {
      const { comments } = await api(`/api/comments?page=${encodeURIComponent(PAGE)}`);
      list.replaceChildren(...comments.map(renderComment));
      updateCount();
    } catch {
      showMessage("Impossible de charger les commentaires.");
    }
  }

  // ----- accounts -----
  function showUser(user) {
    authForm.hidden = !!user;
    form.hidden = !user;
    if (user) whoami.textContent = user.username;
    setStatus(authStatus, "");
    setStatus(status, "");
  }

  function setMode(isRegister) {
    registering = isRegister;
    authTitle.textContent = isRegister ? "Créer un compte" : "Connectez-vous pour commenter";
    authSubmit.textContent = isRegister ? "Créer le compte" : "Se connecter";
    authToggle.textContent = isRegister ? "J'ai déjà un compte" : "Créer un compte";
    authForm.elements.password.autocomplete = isRegister ? "new-password" : "current-password";
    setStatus(authStatus, isRegister ? "Mot de passe : au moins 8 caractères." : "");
  }

  authToggle.addEventListener("click", () => setMode(!registering));

  authForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = authForm.elements.username.value.trim();
    const password = authForm.elements.password.value;
    if (!username || !password) {
      return setStatus(authStatus, "Entrez votre nom d'utilisateur et votre mot de passe.", true);
    }

    authSubmit.disabled = true;
    setStatus(authStatus, registering ? "Création du compte…" : "Connexion…");
    try {
      const { user } = await api(registering ? "/api/register" : "/api/login", { username, password });
      authForm.reset();
      setMode(false);
      showUser(user);
    } catch (err) {
      setStatus(authStatus, err.message, true);
    } finally {
      authSubmit.disabled = false;
    }
  });

  $("logout").addEventListener("click", async () => {
    await api("/api/logout", {}).catch(() => {});
    showUser(null);
  });

  // ----- posting -----
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const message = form.elements.message.value.trim();
    if (!message) return setStatus(status, "Écrivez un commentaire.", true);

    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    setStatus(status, "Publication…");
    try {
      const { comment } = await api("/api/comments", { page: PAGE, message });
      list.querySelector(".empty")?.remove();
      list.prepend(renderComment(comment));
      updateCount();
      form.elements.message.value = "";
      setStatus(status, "Merci! Votre commentaire est publié.");
    } catch (err) {
      setStatus(status, err.message, true);
      if (/connectez-vous/i.test(err.message)) showUser(null);
    } finally {
      button.disabled = false;
    }
  });

  api("/api/me").then(({ user }) => showUser(user)).catch(() => showUser(null));
  loadComments();
}
