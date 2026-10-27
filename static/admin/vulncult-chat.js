(function () {
  const root = document.querySelector(".vc-chat-page");
  if (!root) return;

  const messagesUrl = root.dataset.chatUrl;
  const stream = document.getElementById("vc-chat-stream");
  const form = document.getElementById("vc-chat-form");
  const textarea = document.getElementById("vc-chat-input");
  const status = document.getElementById("vc-chat-status");
  const csrfInput = form.querySelector("[name=csrfmiddlewaretoken]");
  if (!messagesUrl || !stream || !form || !textarea || !status || !csrfInput) return;
  const csrfToken = csrfInput.value;

  function render(messages) {
    stream.replaceChildren();
    if (!messages.length) {
      const empty = document.createElement("p");
      empty.className = "vc-empty";
      empty.textContent = "No messages yet. Start the operator log below.";
      stream.appendChild(empty);
      return;
    }
    messages.forEach(function (message) {
      const article = document.createElement("article");
      article.className = "vc-chat-message";
      article.dataset.messageId = message.id;

      const meta = document.createElement("div");
      meta.className = "vc-chat-meta";
      const author = document.createElement("strong");
      author.textContent = message.author || "operator";
      const time = document.createElement("time");
      time.dateTime = message.created_at;
      time.textContent = message.display_time;
      meta.append(author, time);

      const body = document.createElement("p");
      body.textContent = message.body;

      article.append(meta, body);
      stream.appendChild(article);
    });
    stream.scrollTop = stream.scrollHeight;
  }

  async function refresh() {
    try {
      const response = await fetch(messagesUrl, { headers: { Accept: "application/json" } });
      if (!response.ok) return;
      const data = await response.json();
      render(data.messages || []);
    } catch (error) {
      /* Keep the last rendered state; the form remains usable. */
    }
  }

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    const body = textarea.value.trim();
    if (!body) {
      status.textContent = "Write a message first.";
      textarea.focus();
      return;
    }
    status.textContent = "Sending...";
    try {
      const response = await fetch(messagesUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": csrfToken,
          Accept: "application/json",
        },
        body: JSON.stringify({ body: body }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || `Message could not be sent (HTTP ${response.status}).`);
      textarea.value = "";
      status.textContent = "Sent.";
      await refresh();
      window.setTimeout(function () { status.textContent = ""; }, 1800);
    } catch (error) {
      status.textContent = error.message || "Message could not be sent.";
    }
  });

  window.setInterval(refresh, 5000);
  refresh();
})();
