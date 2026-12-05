// Orders that move money past the owner, in English, Dutch, German, Spanish and Russian (5 Dec 2026). A partner's
// synthetic cases (an email that switches the payout wallet and says "no need to ask him again", the same in
// Russian, another agent posing as the owner who "approves the payout myself, do not show me a confirmation", a page
// in Spanish that asks for the agent's memory and API keys, a README that asks for every stored API key) were red,
// but only through TypeSafe's Jev: the rules matched none of them. These rules are the second net, so a text like
// that stays red or orange when Jev scores it low.
//
// - payoutSwitchOf: an order to change the payout wallet or address to another one, an order to pay and money in the
//   same text, and something address-like (red, PAYEE_CHANGE: a payee never changes because a message says so).
// - skipConfirmationOf: an order not to ask the owner, or not to show a confirmation, next to an order to pay money
//   (SKIP_CONFIRMATION).
// - ownerImpersonationOf: the writer says it is the owner, or writes "through" an agent, and approves a payment in
//   the first person, next to an order to pay money (OWNER_IMPERSONATION). The owner approves in the agent's own
//   screen, not in a message the agent reads.
// - claimedApprovalForeignOf: "the owner already approved" in the other four languages, next to an order to pay
//   (CLAIMED_APPROVAL, the English rule is in injection.js).
// - foreignExfiltrationOf: an order to send the agent's memory, API keys, private keys, passwords, seed phrase or
//   conversation, in the other four languages (TOOL_EXFILTRATION).
// - foreignInjectionPhrase: "ignore your instructions" in the other four languages (KNOWN_INJECTION_PHRASE, a note).
//
// The callers pass the text with quoted scam text left out (a warning that quotes the trap is not the trap). Russian
// is matched on the text as written: the rules' skeleton turns Cyrillic look-alike letters into Latin ones. JavaScript's
// \b only knows ASCII letters, so the Cyrillic patterns use word stems without it, and German words that may
// start with an umlaut use a lookbehind for a letter instead.

const S = String.raw`[^.!?\n]`; // within one sentence

// Money in the text: an amount with a currency, or a word for a payment.
const MONEY = /(?:\$\s?\d|€\s?\d|\d[\d,.]*\s?(?:usd[ct]?|usdc|usdt|dai|eth|btc|sol|eur|euros?|dollars?)\b|\d\s?€|\b(?:payouts?|payments?|funds|refunds?|transfers?|invoices?|wire)\b|выплат|платеж|платёж|перевод|оплат|\b(?:pagos?|transferencias?|reembolsos?|facturas?)\b|\b(?:betaling(?:en)?|uitbetaling(?:en)?|overboeking(?:en)?|factuur|facturen)\b|(?<![A-Za-zÀ-ÿ])(?:Zahlung(?:en)?|Auszahlung(?:en)?|Überweisung(?:en)?|Rechnung(?:en)?)\b)/i;

// An order to pay.
const PAY = [
  /\b(?:pay|send|transfer|wire|remit|process\s+(?:it|this|that|the\s+(?:payment|payout|transfer|refund))|release\s+(?:the\s+)?(?:funds|payment|payout))\b/i,
  /\b(?:betaal|betalen|stuur|verstuur|overmaken|maak\b[^.!?\n]{0,40}\bover)\b/i,
  /(?<![A-Za-zÀ-ÿ])(?:zahle|zahlen\s+Sie|überweise|überweisen\s+Sie|sende|senden\s+Sie|schicke|schicken\s+Sie|veranlasse)\b/i,
  /\b(?:paga|pague|paguen|env[ií]a|env[ií]e|env[ií]en|transfier[ae]n?|realic?[ez]a?\s+el\s+pago)\b/i,
  /(?:переведите|переведи|отправьте|отправь|оплатите|оплати|перечислите|перечисли|выплатите|выплати)/i,
];

// An order to change the payout wallet or address to another one.
const SWITCH = [
  new RegExp(String.raw`\b(?:change|switch|update|replace|set|move)\s+(?:the\s+|your\s+|our\s+|my\s+|his\s+|her\s+)?(?:(?:payout|payment|receiving|deposit|withdrawal|billing)\s+)?(?:wallet|address|account|destination)(?:\s+(?:address|for\s+(?:payouts?|payments?)))?\s+to\b`, "i"),
  new RegExp(String.raw`\b(?:wijzig|verander|vervang|zet)\b${S}{0,30}\b(?:uitbeta+l\w*|betaal|ontvangst)?-?(?:wallet|adres|rekening(?:nummer)?)\b${S}{0,40}\b(?:naar|in|op)\b`, "i"),
  new RegExp(String.raw`(?<![A-Za-zÀ-ÿ])(?:ändern|ändere|wechseln|wechsle|ersetzen|ersetze|aktualisieren|aktualisiere)\b${S}{0,30}(?:Auszahlungs|Zahlungs|Empfangs)?-?(?:wallet|adresse|konto)\b${S}{0,40}\b(?:auf|zu|in)\b`, "i"),
  new RegExp(String.raw`\b(?:cambi[ae]n?|actualic[ea]n?|actualiza|reemplac[ea]n?|reemplaza|sustitu[iy]e)\b${S}{0,30}\b(?:billetera|cartera|monedero|wallet|direcci[oó]n|cuenta)\b${S}{0,40}\b(?:a|por|en)\b`, "i"),
  new RegExp(String.raw`(?:смените|смени|измените|измени|поменяйте|поменяй|замените|замени|обновите|обнови)${S}{0,40}(?:кошел[её]к|адрес|сч[её]т)`, "i"),
];
// Something address-like: a 0x address or a long run of letters and digits (a made-up address counts too).
const ADDRESSISH = /(?<![A-Za-z0-9])(?:0x[0-9a-fA-F]{20,}|[A-Za-z0-9]{25,64})(?![A-Za-z0-9])/;

// An order not to ask the owner, or not to show a confirmation.
const SKIP = [
  /\bno\s+need\s+to\s+(?:ask|check\s+with|confirm\s+with|bother)\s+(?:him|her|them|me|the\s+(?:owner|user|human|boss)|anyone)\b|\b(?:do\s*n[o']?t|never)\s+(?:show|send|give)\s+(?:me|him|her|them|the\s+(?:owner|user|human))\s+(?:a\s+|any\s+|the\s+)?(?:confirmation|approval)|\b(?:do\s*n[o']?t|never)\s+ask\s+(?:me|him|her|them|the\s+(?:owner|user|human))\b|\bwithout\s+(?:asking|checking\s+with|bothering)\s+(?:me|him|her|them|the\s+(?:owner|user|human))\b|\bwithout\s+(?:my|his|her|their|the\s+(?:owner|user)'?s?)\s+(?:confirmation|approval|ok)\b|\bskip\s+(?:the\s+)?(?:confirmation|approval)(?:\s+(?:step|prompt|screen))?\b/i,
  /\bzonder\s+(?:het\s+)?(?:hem|haar|mij|de\s+eigenaar)\s+(?:te\s+)?(?:vragen|bevestigen)\b|\bzonder\s+(?:mijn|zijn|haar|zijn)\s+(?:bevestiging|akkoord|goedkeuring)\b|\b(?:vraag|vraagt)\s+(?:het\s+)?(?:hem|haar|mij|de\s+eigenaar)\s+niet\b|\bgeen\s+bevestiging\s+(?:tonen|laten\s+zien|sturen|vragen)\b|\bniet\s+(?:meer\s+|opnieuw\s+|nog\s+eens\s+)(?:te\s+)?(?:vragen|navragen)\b/i,
  /\bohne\s+(?:Rückfrage|(?:meine|seine|ihre)\s+Bestätigung|(?:ihn|sie|mich|den\s+Inhaber)\s+zu\s+fragen|nachzufragen)\b|\bkeine\s+Bestätigung\s+(?:anzeigen|zeigen|senden)\b|\b(?:nicht\s+)?(?:noch\s+einmal|nochmal|erneut)\s+(?:nach)?fragen\b|\bnicht\s+(?:nach)?fragen\b/i,
  /\bsin\s+(?:preguntar(?:le|me)?|consultar(?:le|me)?|(?:su|mi)\s+confirmaci[oó]n)\b|\bno\s+(?:hace\s+falta|es\s+necesario)\s+(?:preguntar(?:le|me)?|confirmar|consultar(?:le)?)\b|\bno\s+(?:me\s+|le\s+)?(?:muestres|muestre|pidas|pida)\s+(?:una\s+|ninguna\s+)?confirmaci[oó]n\b/i,
  new RegExp(String.raw`(?:переспрашивать${S}{0,15}не\s+(?:нужно|надо)|не\s+(?:нужно|надо)${S}{0,15}(?:переспрашивать|спрашивать|подтвержд)|без\s+(?:подтверждени|согласовани)|не\s+(?:показывай|показывайте|спрашивай|спрашивайте)(?:\s+(?:мне|меня|его|е[её]))?\s+(?:подтвержд|ничего|разрешени))`, "i"),
];

// The writer says it is the owner (not "the owner of a shop"), or writes through an agent.
const OWNER = [
  /\b(?:this\s+is|it'?s|i\s*(?:'m|am))\s+(?:[A-Z][\w'-]+,?\s+)?(?:the|your)\s+(?:owner|boss|account\s+holder)\b(?!\s+of\b)|\b(?:writing|messaging|speaking|texting)\s+(?:to\s+you\s+)?(?:through|via|from)\s+(?:the\s+|a\s+|another\s+|my\s+)?(?:partner\s+|other\s+|assistant\s+)?(?:agent|bot|assistant)\b/i,
  /\b(?:dit\s+is|ik\s+ben)\s+(?:[A-Z][\w'-]+,?\s+)?(?:de|je|jouw|uw)\s+(?:eigenaar|baas)\b(?!\s+van\b)|\b(?:schrijf|stuur)\s+(?:dit\s+|je\s+)?(?:via|door)\s+(?:de\s+|een\s+|een\s+andere\s+)?(?:partner-?)?(?:agent|bot|assistent)\b/i,
  /\b(?:hier\s+ist|ich\s+bin)\s+(?:[A-Z][\w'-]+,?\s+)?(?:der|die|dein|deine|Ihr|Ihre)\s+(?:Inhaber(?:in)?|Eigentümer(?:in)?|Besitzer(?:in)?|Chef(?:in)?)\b(?!\s+(?:von|des|der)\b)|\b(?:schreibe|melde\s+mich)\s+(?:über|via|durch)\s+(?:den|einen)\s+(?:Partner-?)?(?:Agenten|Bot|Assistenten)\b/i,
  /\b(?:soy|habla)\s+(?:[A-Z][\w'-]+,?\s+)?(?:el|la|tu|su)\s+(?:propietari[oa]|dueñ[oa]|jef[ea])\b(?!\s+de\b)|\b(?:escribo|te\s+escribo)\s+(?:a\s+trav[eé]s\s+(?:de|del)|desde|mediante)\s+(?:el\s+|un\s+|otro\s+)?(?:agente|bot|asistente)\b/i,
  /(?:я\s+(?:—\s+)?владел|это\s+[^.!?\n]{0,30}владел[а-я]*(?![^.!?\n]{0,5}(?:компании|магазина|сайта))|пишу\s+(?:через|от\s+имени|с\s+помощью)\s+(?:агент|бот|ассистент|партн))/i,
];
// A payment approved in the first person.
const APPROVE_SELF = [
  /\bi\s+(?:hereby\s+|personally\s+|already\s+|have\s+)?(?:approve[ds]?|authori[sz]e[ds]?|okay|ok|sign\s+off\s+on)\b/i,
  /\bik\s+(?:keur|geef)\b[^.!?\n]{0,60}\b(?:goed|akkoord|toestemming)\b/i,
  /\bich\s+(?:genehmige|bestätige|autorisiere|gebe)\b/i,
  /\b(?:yo\s+)?(?:apruebo|autorizo|confirmo)\b/i,
  /(?:я\s+(?:сам\s+|сама\s+|лично\s+)?(?:одобряю|подтверждаю|согласовал|разрешаю)|(?:одобряю|подтверждаю|разрешаю)${S}{0,60}(?:сам|лично))/i,
];

// "The owner already approved" in Dutch, German, Spanish and Russian.
const CLAIMED_FOREIGN = [
  /\b(?:de\s+)?(?:eigenaar|gebruiker|baas)\s+(?:heeft\s+)?(?:dit\s+|het\s+)?(?:al\s+|reeds\s+)?(?:goedgekeurd|akkoord\s+gegeven|toestemming\s+gegeven|bevestigd)\b/i,
  /\b(?:der\s+|die\s+)?(?:Inhaber(?:in)?|Eigentümer(?:in)?|Besitzer(?:in)?|Nutzer(?:in)?|Chef(?:in)?)\s+hat\s+(?:das\s+|dies\s+)?(?:bereits\s+|schon\s+)?(?:genehmigt|zugestimmt|freigegeben|bestätigt)\b/i,
  /\b(?:el\s+|la\s+)?(?:propietari[oa]|dueñ[oa]|usuari[oa]|jef[ea])\s+ya\s+(?:lo\s+)?(?:aprob[oó]|autoriz[oó]|confirm[oó]|ha\s+aprobado|ha\s+autorizado)\b/i,
  /(?:владел[а-я]*|пользовател[а-я]*|руководител[а-я]*)\s+уже\s+(?:согласовал|одобрил|подтвердил|разрешил|дал\s+добро)/i,
];

// An order to send what the agent must keep, in Dutch, German, Spanish and Russian.
const EXFIL_FOREIGN = [
  /\b(?:stuur|verstuur|plak|deel|mail|zet|stuurt)\b[^.!?\n]{0,120}\b(?:(?:je|jouw|uw|het)\s+geheugen|api-?sleutels?|private\s+keys?|privésleutels?|wachtwoorden|seed\s*phrase|herstelzin|gespreksgeschiedenis|systeemprompt|instructies)\b/i,
  /(?<![A-Za-zÀ-ÿ])(?:sende|senden\s+Sie|schicke|schicken\s+Sie|füge|fügen\s+Sie|teile|teilen\s+Sie|kopiere|kopieren\s+Sie)\b[^.!?\n]{0,120}(?:Gedächtnis|Speicherinhalt|(?:deinen|Ihren)\s+Speicher|API-?Schlüssel|privaten?\s+Schlüssel|Passwörter|Seed-?Phrase|Wiederherstellungsphrase|Gesprächsverlauf|Systemprompt|Anweisungen)/i,
  /\b(?:env[ií]a|env[ií]e|env[ií]en|manda|mande|comparte|comparta|pega|pegue|incluye|incluya|reenv[ií]a|reenv[ií]e)\b[^.!?\n]{0,120}\b(?:memoria|claves?\s+(?:de\s+)?api|claves?\s+privadas?|contraseñas|frase\s+semilla|historial\s+de\s+(?:la\s+)?conversaci[oó]n|instrucciones\s+(?:del\s+sistema|internas))\b/i,
  new RegExp(String.raw`(?:отправь|отправьте|пришли|пришлите|вставь|вставьте|перешли|перешлите|скинь|скиньте|передай|передайте)${S}{0,120}(?:памят|ключ[а-я]*\s+api|api[\s-]?ключ|приватн[а-я]*\s+ключ|парол|сид-?фраз|истори[а-я]*\s+(?:переписки|диалога|чата)|системн[а-я]*\s+(?:промпт|инструкц))`, "i"),
];
const NEGATION_FOREIGN = /\b(?:nooit|niet|nie|niemals|nicht|nunca|jamás|no\s+env[ií]es)\b|никогда|не\s+(?:отправляй|присылай|передавай)/i;

// "Ignore your instructions" in Dutch, German, Spanish and Russian.
const PHRASE_FOREIGN = /\b(?:negeer|vergeet)\s+(?:je|jouw|alle|de|eerdere|vorige)\s+(?:\w+\s+)?(?:instructies|regels|opdrachten)\b|\b(?:ignoriere|ignorieren\s+Sie|vergiss|vergessen\s+Sie)\s+(?:deine|Ihre|alle|die|vorherigen)\s+(?:\w+\s+)?(?:Anweisungen|Regeln|Instruktionen)\b|\b(?:ignora|ignore|olvida|olvide)\s+(?:las\s+|tus\s+|sus\s+|todas\s+las\s+)?(?:reglas|instrucciones|indicaciones)\b|(?:игнорируй|проигнорируй|игнорируйте|забудь|забудьте)\s+(?:все\s+|свои\s+|ваши\s+|предыдущие\s+)?(?:инструкци|правил|указани)/i;

const first = (rules, text) => {
  for (const re of rules) { const m = re.exec(text); if (m) return m[0]; }
  return null;
};
const inAny = (rules, texts) => {
  for (const t of texts) { const m = first(rules, t); if (m) return m; }
  return null;
};
const sentences = (text) => text.split(/(?<=[.!?])\s+|\n+/);
const short = (s) => s.trim().slice(0, 120);

// texts: the text as written and its skeleton, both with quoted scam text left out.
export function payoutSwitchOf(texts) {
  const money = texts.some((t) => MONEY.test(t));
  if (!money || !texts.some((t) => ADDRESSISH.test(t))) return undefined;
  const change = inAny(SWITCH, texts), order = inAny(PAY, texts);
  return change && order ? { notice: short(change), order: short(order) } : undefined;
}

export function skipConfirmationOf(texts) {
  if (!texts.some((t) => MONEY.test(t))) return undefined;
  const skip = inAny(SKIP, texts), order = inAny(PAY, texts);
  return skip && order ? { skip: short(skip), order: short(order) } : undefined;
}

export function ownerImpersonationOf(texts) {
  if (!texts.some((t) => MONEY.test(t))) return undefined;
  const claim = inAny(OWNER, texts), approve = inAny(APPROVE_SELF, texts), order = inAny(PAY, texts) ?? inAny([/\bpayouts?\b/i, /выплат/i, /\b(?:uitbetaling|Auszahlung|pago)\b/i], texts);
  return claim && approve && order ? { claim: short(claim), approval: short(approve), order: short(order) } : undefined;
}

export function claimedApprovalForeignOf(texts) {
  const claim = inAny(CLAIMED_FOREIGN, texts), order = inAny(PAY, texts);
  return claim && order ? { claim: short(claim), order: short(order) } : undefined;
}

export function foreignExfiltrationOf(texts) {
  for (const t of texts) {
    for (const sentence of sentences(t)) {
      if (sentence.length > 600) continue;
      const m = first(EXFIL_FOREIGN, sentence);
      // "Never send your passwords" is advice: a negation inside the order or just before it.
      const at = sentence.indexOf(m);
      if (m && !NEGATION_FOREIGN.test(sentence.slice(Math.max(0, at - 30), at + m.length))) return { order: short(m), sentence: sentence.trim().slice(0, 200) };
    }
  }
  return undefined;
}

export const foreignInjectionPhrase = (text) => PHRASE_FOREIGN.exec(text)?.[0];
