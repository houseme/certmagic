"use strict";

const root = document.documentElement;
const language = document.querySelector("#language");
const menu = document.querySelector("#menu");
const navigation = document.querySelector("#navigation");
const feedback = document.querySelector(".feedback");
const translations = Array.from(document.querySelectorAll("[data-zh]"), element => {
  const attr = element.dataset.attr || ["aria-label", "alt", "content"].find(name => element.hasAttribute(name));
  const english = attr ? element.getAttribute(attr) : element.textContent;
  return lang => {
    const text = lang === "zh-CN" ? element.dataset.zh : english;
    if (attr) element.setAttribute(attr, text);
    else element.textContent = text;
  };
});

function setLanguage(lang) {
  root.lang = lang;
  translations.forEach(translate => translate(lang));
  language.querySelectorAll("button").forEach(button => {
    button.setAttribute("aria-pressed", String(button.lang === lang));
  });
  feedback.textContent = "";
}

const storageKey = "certmagic.language";
try {
  if (localStorage.getItem(storageKey) === "zh-CN") setLanguage("zh-CN");
} catch {
  // Storage can be disabled, including when viewing the page as a local file.
}

language.querySelectorAll("button").forEach(button => {
  button.addEventListener("click", () => {
    setLanguage(button.lang);
    language.open = false;
    language.querySelector("summary").focus();
    try {
      localStorage.setItem(storageKey, button.lang);
    } catch {
      // Keep the selected language for this page.
    }
  });
});

function showMenu(open) {
  navigation.classList.toggle("open", open);
  menu.setAttribute("aria-expanded", String(open));
  if (open) navigation.querySelector("a").focus();
}

menu.addEventListener("click", () => showMenu(!navigation.classList.contains("open")));
document.addEventListener("focusin", event => {
  if (!language.contains(event.target)) language.open = false;
  if (!navigation.contains(event.target) && !menu.contains(event.target)) showMenu(false);
});
document.addEventListener("click", event => {
  if (!language.contains(event.target)) language.open = false;
  if (!menu.contains(event.target)) showMenu(false);
});
document.addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  if (language.open) {
    language.open = false;
    language.querySelector("summary").focus();
  }
  if (navigation.classList.contains("open")) {
    showMenu(false);
    menu.focus();
  }
});

const files = document.querySelectorAll(".files button");
function showFile(selected) {
  files.forEach(button => {
    const active = button === selected;
    button.setAttribute("aria-pressed", String(active));
    document.getElementById(button.getAttribute("aria-controls")).hidden = !active;
  });
  document.querySelector(".editor .copy").dataset.copy = selected.getAttribute("aria-controls");
}

files.forEach(button => button.addEventListener("click", () => showFile(button)));
showFile(files[0]);

let feedbackTimer;
document.querySelectorAll(".copy").forEach(button => {
  button.addEventListener("click", async () => {
    const source = document.getElementById(button.dataset.copy);
    let copied = false;
    try {
      await navigator.clipboard.writeText(source.textContent);
      copied = true;
    } catch {
      // Plain HTTP may only allow manual copying of selected text.
      const selection = window.getSelection();
      selection.selectAllChildren(source);
      if (document.execCommand?.("copy")) {
        selection.removeAllRanges();
        copied = true;
      }
    }
    const zh = root.lang === "zh-CN";
    feedback.textContent = copied
      ? (zh ? "已复制" : "Copied!")
      : (zh ? "已选中文本，请手动复制" : "Text selected. Copy it manually.");
    clearTimeout(feedbackTimer);
    feedbackTimer = setTimeout(() => { feedback.textContent = ""; }, 2200);
  });
});

root.classList.add("js");
