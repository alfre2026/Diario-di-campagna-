#!/usr/bin/env python3
"""Banca dati dei prodotti fitosanitari del Ministero della Salute -> ministero/prodotti.json

Gira ogni giorno su GitHub (procedura «Banca dati del Ministero») e salva, accanto all'app,
i dati ufficiali che il Quaderno usa per i controlli: stato dell'autorizzazione, scadenza,
revoche, data e collegamento dell'ultima etichetta autorizzata.
Solo lettura delle pagine pubbliche, una richiesta al secondo.
"""
import datetime, html, http.client, json, os, re, ssl, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
from html.parser import HTMLParser

BASE = "https://www.fitosanitari.salute.gov.it/fitosanitariws_new/"
LISTA = BASE + "FitosanitariServlet?ACTION=cercaSostanza&FROM={a}&TO={b}&PROVENIENZA=LISTA"
UA = "Mozilla/5.0 (compatible; QuadernoBot/1.0; +https://github.com/alfre2026/Diario-di-campagna-)"
CARTELLA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ministero")
PAUSA = 1.0
DAL = "2020-01-01"          # revocati e scaduti: si tengono quelli con date da qui in poi
diag = []                   # diagnosi leggibile, salvata in ministero/diagnosi.txt
richieste = 0


def log(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    diag.append(s)


def _pem(dati):
    """Certificato scaricato (DER, PEM o PKCS#7) in formato PEM."""
    if b"-----BEGIN CERTIFICATE" in dati:
        return dati.decode("ascii", "ignore")
    for cmd in (["openssl", "x509", "-inform", "DER", "-outform", "PEM"],
                ["openssl", "pkcs7", "-inform", "DER", "-print_certs"]):
        p = subprocess.run(cmd, input=dati, capture_output=True)
        if b"BEGIN CERTIFICATE" in p.stdout:
            return p.stdout.decode("ascii", "ignore")
    return ""


def _aia(pem):
    p = subprocess.run(["openssl", "x509", "-noout", "-text"], input=pem.encode(), capture_output=True)
    t = p.stdout.decode("utf-8", "ignore")
    sogg = re.search(r"Subject: (.*)", t)
    emit = re.search(r"Issuer: (.*)", t)
    return re.findall(r"CA Issuers - URI:(\S+)", t), (sogg.group(1) if sogg else ""), (emit.group(1) if emit else "")


def contesto_ministero():
    """Il server del Ministero non invia i certificati intermedi: si scaricano dall'indirizzo
    indicato nel certificato stesso (AIA) e si aggiungono a quelli di sistema. La verifica resta
    completa: la catena deve comunque arrivare a una radice attendibile del sistema."""
    ctx = ssl.create_default_context()
    try:
        host = urllib.parse.urlparse(BASE).hostname
        foglia = ssl.get_server_certificate((host, 443), timeout=60)
        intermedi, da_vedere = [], [foglia]
        for _ in range(3):
            nuovi = []
            for pem in da_vedere:
                urls, sogg, emit = _aia(pem)
                log("certificato:", sogg, "| emesso da:", emit, "| AIA:", ", ".join(urls) or "nessuno")
                for u in urls:
                    try:
                        c = _pem(urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": UA}), timeout=60).read())
                        if c and c not in intermedi:
                            intermedi.append(c)
                            nuovi.append(c)
                    except Exception as e:
                        log("  intermedio non scaricato:", u, "-", e)
            da_vedere = nuovi
            if not nuovi:
                break
        if intermedi:
            ctx.load_verify_locations(cadata="".join(intermedi))
        if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
            ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN   # niente scorciatoie: serve la radice
        log("certificati intermedi aggiunti:", len(intermedi))
    except Exception as e:
        log("preparazione dei certificati non riuscita:", e)
    return ctx


CTX = None


def scarica(url, tentativi=4):
    global richieste, CTX
    if CTX is None and url.startswith(BASE):
        CTX = contesto_ministero()
    for t in range(tentativi):
        try:
            richieste += 1
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "it-IT,it;q=0.9"})
            with urllib.request.urlopen(req, timeout=120, context=CTX if url.startswith(BASE) else None) as r:
                dati = r.read()
                cs = r.headers.get_content_charset() or ""
            for enc in [cs, "utf-8", "cp1252", "latin-1"]:
                if not enc:
                    continue
                try:
                    return dati.decode(enc)
                except (UnicodeDecodeError, LookupError):
                    pass
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError) as e:
            log("  tentativo", t + 1, "fallito:", url, "-", e)
            time.sleep(5 * (t + 1))
    raise RuntimeError("impossibile scaricare " + url)


class Tabelle(HTMLParser):
    """Tutte le tabelle della pagina: righe di celle con testo e collegamenti."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tabelle, self.pila, self.riga, self.cella = [], [], None, None

    def chiudi_cella(self):
        if self.cella is not None and self.riga is not None:
            self.cella["t"] = re.sub(r"\s+", " ", self.cella["t"]).strip()
            self.riga.append(self.cella)
        self.cella = None

    def chiudi_riga(self):
        self.chiudi_cella()
        if self.riga is not None and self.pila:
            self.pila[-1].append(self.riga)
        self.riga = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "table":
            self.chiudi_riga()
            self.pila.append([])
        elif tag == "tr" and self.pila:
            self.chiudi_riga()
            self.riga = []
        elif tag in ("td", "th") and self.pila:
            if self.riga is None:
                self.riga = []
            self.chiudi_cella()
            self.cella = {"t": "", "h": []}
        elif tag == "a" and self.cella is not None and a.get("href"):
            self.cella["h"].append(a["href"])
        elif tag == "br" and self.cella is not None:
            self.cella["t"] += " "

    def handle_endtag(self, tag):
        if tag in ("td", "th"):
            self.chiudi_cella()
        elif tag == "tr":
            self.chiudi_riga()
        elif tag == "table" and self.pila:
            self.chiudi_riga()
            self.tabelle.append(self.pila.pop())

    def handle_data(self, d):
        if self.cella is not None:
            self.cella["t"] += d


COLONNE = [  # chiave, parola dell'intestazione
    ("reg", "NUMERO REGISTRAZ"), ("nome", "PRODOTTO"), ("impresa", "IMPRESA"), ("dataReg", "DATA REGISTRAZ"),
    ("scadenza", "SCADENZA AUTORIZZ"), ("attivita", "ATTIVITA"), ("form", "FORM"), ("sostanze", "SOSTANZE ATTIVE"),
    ("contenuto", "CONTENUTO"), ("ip", "IP"), ("pfnpo", "PFNPO"), ("pfnpe", "PFNPE"), ("stato", "STATO AMMIN"),
    ("motivo", "MOTIVO DELLA REVOCA"), ("decreto", "DATA DECRETO REVOCA"), ("decorrenza", "DATA DECORRENZA REVOCA"),
    ("smaltimento", "DATA SMALTIMENTO SCORTE"), ("etichetta", "ETICHETTA"),
]


def mappa_intestazione(celle):
    testi = [re.sub(r"[^A-Z0-9 ]", "", html.unescape(c["t"]).upper().replace("À", "A")).strip() for c in celle]
    m = {}
    for i, t in enumerate(testi):
        for k, parola in COLONNE:
            p = re.sub(r"[^A-Z0-9 ]", "", parola)
            if k in m:
                continue
            # le colonne corte (IP, FORM, PRODOTTO) devono coincidere, le altre basta che comincino così
            if (len(p) <= 8 and (t == p or t.startswith(p + " "))) or (len(p) > 8 and t.startswith(p)):
                if k == "nome" and t != "PRODOTTO":
                    continue
                m[k] = i
                break
    return m if "reg" in m and "nome" in m else None


def data_iso(s):
    m = re.search(r"(\d{1,2})/(\d{1,2})/(\d{4})", s or "")
    return "%s-%02d-%02d" % (m.group(3), int(m.group(2)), int(m.group(1))) if m else ""


def righe_prodotti(pagina, url):
    p = Tabelle()
    p.feed(pagina)
    p.close()
    out, intest = [], None
    for tab in p.tabelle:
        m = None
        for riga in tab:
            mm = mappa_intestazione(riga)
            if mm:
                m = mm
                intest = [c["t"] for c in riga]
                continue
            if not m or len(riga) <= max(m.values()) - 3:
                continue
            reg = riga[m["reg"]]["t"] if m["reg"] < len(riga) else ""
            if not re.fullmatch(r"\d{3,7}", reg):
                continue
            r = {}
            for k, i in m.items():
                r[k] = riga[i]["t"] if i < len(riga) else ""
            et = riga[m["etichetta"]] if "etichetta" in m and m["etichetta"] < len(riga) else {"t": "", "h": []}
            r["etData"] = data_iso(et["t"])
            r["etUrl"] = urllib.parse.urljoin(url, html.unescape(et["h"][0])) if et["h"] else ""
            nm = riga[m["nome"]]
            r["url"] = urllib.parse.urljoin(url, html.unescape(nm["h"][0])) if nm["h"] else ""
            out.append(r)
    return out, intest


def valido(stato):
    return not re.search(r"revocat|scadut|decadut|sospes|annullat", stato or "", re.I)


CAMPI = ["reg", "nome", "impresa", "dataReg", "scadenza", "attivita", "form", "sostanze", "contenuto",
         "stato", "motivo", "decreto", "decorrenza", "smaltimento", "etData", "etUrl", "pfnpo", "pfnpe", "ip"]
MINUTI = float(os.environ.get("MINUTI_MAX", "80"))   # oltre, la lettura si interrompe e riprende alla volta dopo


RIGHE_NOTE = 17768          # righe totali dell'elenco al 28/12/2026; poi vale il totale dell'ultima lettura completa
ATTESE_VUOTE = [30, 60, 120, 300, 600]   # secondi di attesa quando il server risponde con una pagina vuota o monca
GIORNI_AVVISO = 3           # l'esecuzione risulta fallita (e arriva l'e-mail) solo se i dati sono più vecchi di così


def dati_salvati():
    try:
        with open(os.path.join(CARTELLA, "prodotti.json"), encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        log("file precedente assente o illeggibile:", e)
        return {}


def rimanda(motivo, salvati, codice):
    """Lettura non riuscita: i dati pubblicati restano validi, si riprova alla prossima esecuzione.
    Si segnala l'errore solo se i dati sono ormai vecchi."""
    log(motivo)
    limite = (datetime.datetime.utcnow() - datetime.timedelta(days=GIORNI_AVVISO)).isoformat()
    if salvati.get("aggiornato", "") < limite:
        log("ATTENZIONE: dati fermi al", salvati.get("aggiornato") or "mai", "- serve un controllo")
        raise SystemExit(codice)
    log("restano validi i dati del", salvati["aggiornato"], "- si riprova alla prossima esecuzione")


def leggi_pagina(a, passo, attese, scadenza):
    """Righe della pagina. Se manca qualcosa prima della fine dell'elenco è un inciampo del server:
    si aspetta e si richiede la stessa pagina. None = il server non si è ripreso."""
    url = LISTA.format(a=a, b=a + passo - 1)
    for pausa in ATTESE_VUOTE + [None]:
        pagina, rr = "", []
        try:
            pagina = scarica(url)
            rr, _ = righe_prodotti(pagina, url)
        except RuntimeError as e:
            log(" ", e)
            if a >= attese * 0.99:
                rr = None                 # errore di rete: non vuol dire che l'elenco è finito
        if rr is not None and (len(rr) >= passo or a + len(rr) >= attese):
            return rr
        # elenco un po' più corto dell'ultima volta: lo si accetta solo se la risposta resta la stessa
        if rr is not None and a + len(rr) >= attese * 0.99 and pausa in (300, 600, None):
            return rr
        testo = re.sub(r"\s+", " ", re.sub(r"(?s)<(script|style).*?</\1>|<[^>]+>", " ", pagina)).strip()
        log("  pagina incompleta dalla riga", a, "-", len(rr or []), "righe su", passo, "- risposta:", testo[:200] or "(vuota)")
        if pausa is None or time.time() + pausa > scadenza:
            return None
        time.sleep(pausa)


def normalizza(r):
    for k in ("dataReg", "scadenza", "decreto", "decorrenza", "smaltimento"):
        r[k] = data_iso(r.get(k, "")) if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", r.get(k, "") or "") else r[k]
    return {k: r.get(k, "") for k in CAMPI}


def tenere(r):
    date = [r[k] for k in ("scadenza", "decreto", "decorrenza", "smaltimento", "etData") if r.get(k)]
    return valido(r.get("stato")) or any(d >= DAL for d in date)


def main():
    t0 = time.time()
    os.makedirs(CARTELLA, exist_ok=True)
    log("Banca dati del Ministero - lettura del", datetime.datetime.utcnow().strftime("%d/%m/%Y %H:%M UTC"), "- tempo massimo", int(MINUTI), "minuti")
    file_parz = os.path.join(CARTELLA, "parziale.json")
    salvati = dati_salvati()
    attese = salvati.get("righe") or RIGHE_NOTE
    if os.environ.get("GITHUB_EVENT_NAME") == "schedule" and salvati.get("aggiornato", "")[:10] == datetime.datetime.utcnow().date().isoformat():
        log("dati già aggiornati oggi: niente da fare")
        return
    tutti, letti, a, passo = {}, 0, 0, 0
    # una lettura rimasta a metà (server lento) riprende da dove era arrivata, se non è troppo vecchia
    if os.path.exists(file_parz):
        try:
            pz = json.load(open(file_parz, encoding="utf-8"))
            if pz.get("inizio", "") >= (datetime.date.today() - datetime.timedelta(days=3)).isoformat():
                tutti = {x[0]: dict(zip(CAMPI, x)) for x in pz["p"]}
                letti, a, passo = pz["letti"], pz["a"], pz["passo"]
                log("riprendo la lettura iniziata il", pz["inizio"], "dalla riga", a, "(" + str(letti), "già lette)")
            else:
                log("lettura a metà troppo vecchia: ricomincio")
        except Exception as e:
            log("lettura a metà illeggibile, ricomincio:", e)
    if not passo:
        # pagine da 100 righe; se il server non regge, da 50
        righe, intest, prima = [], None, ""
        for passo in (100, 50):
            try:
                prima = scarica(LISTA.format(a=0, b=passo - 1), tentativi=2 if passo == 100 else 4)
                righe, intest = righe_prodotti(prima, LISTA.format(a=0, b=passo - 1))
            except RuntimeError:
                righe = []
            if righe:
                break
            log("con", passo, "righe per pagina nessun risultato")
            time.sleep(PAUSA)
        log("intestazione:", intest)
        log("prima pagina:", len(righe), "righe")
        if not righe:
            log("NESSUNA RIGA RICONOSCIUTA. Inizio della pagina:")
            log(prima[:6000])
            return rimanda("il server del Ministero non risponde", salvati, 2)
        if len(righe) < passo:
            passo = len(righe) if len(righe) >= 20 else 50
        log("righe per pagina:", passo)
        for r in righe:
            r = normalizza(r)
            if tenere(r):
                tutti[r["reg"]] = r
        letti, a = len(righe), len(righe)
        inizio = datetime.date.today().isoformat()
    else:
        inizio = pz["inizio"]
    ultimo_log = letti

    def salva_parziale():
        with open(file_parz, "w", encoding="utf-8") as f:
            json.dump({"inizio": inizio, "a": a, "passo": passo, "letti": letti, "p": [[r[k] for k in CAMPI] for r in tutti.values()]},
                      f, ensure_ascii=False, separators=(",", ":"))

    scad = t0 + MINUTI * 60
    while a < 60000:
        if time.time() > scad:
            salva_parziale()
            return rimanda("tempo finito dopo %d righe: la lettura riprende dalla riga %d" % (letti, a), salvati, 4)
        time.sleep(PAUSA)
        rr = leggi_pagina(a, passo, attese, scad)
        if rr is None:
            salva_parziale()
            return rimanda("il server si è bloccato dopo %d righe: la lettura riprende dalla riga %d" % (letti, a), salvati, 5)
        if not rr:
            break
        for r in rr:
            r = normalizza(r)
            if tenere(r):
                tutti[r["reg"]] = r
        letti += len(rr)
        a += passo
        if letti - ultimo_log >= 1000:
            ultimo_log = letti
            log("  lette", letti, "righe,", round((time.time() - t0) / 60), "minuti")
    log("righe lette:", letti, "- prodotti tenuti:", len(tutti), "-", richieste, "richieste,", round(time.time() - t0), "secondi")
    if os.path.exists(file_parz):
        os.remove(file_parz)

    file_p = os.path.join(CARTELLA, "prodotti.json")
    prec = {x[0]: dict(zip(salvati["campi"], x)) for x in salvati["p"]} if salvati else {}
    # protezione: se la lettura di oggi è più povera della precedente, non si sovrascrive nulla
    if letti < 0.99 * attese or (prec and len(tutti) < 0.95 * len(prec)):
        return rimanda("lettura incompleta: %d righe su %d, %d prodotti contro %d" % (letti, attese, len(tutti), len(prec)), salvati, 3)

    campi = CAMPI
    tenuti = [[r[k] for k in campi] for _, r in sorted(tutti.items())]
    oggi = datetime.date.today().isoformat()

    # novità rispetto all'ultima lettura (ultimi 90 giorni)
    file_n = os.path.join(CARTELLA, "novita.json")
    nov = []
    if os.path.exists(file_n):
        try:
            nov = json.load(open(file_n, encoding="utf-8")).get("n", [])
        except Exception:
            nov = []
    if prec:
        for x in tenuti:
            r = dict(zip(campi, x))
            p = prec.get(r["reg"])
            if not p:
                nov.append({"d": oggi, "reg": r["reg"], "nome": r["nome"], "c": "nuovo prodotto"})
                continue
            for k, nome in (("etData", "etichetta"), ("stato", "stato"), ("scadenza", "scadenza"), ("smaltimento", "smaltimento scorte")):
                if p.get(k, "") != r.get(k, ""):
                    nov.append({"d": oggi, "reg": r["reg"], "nome": r["nome"], "c": nome, "da": p.get(k, ""), "a": r.get(k, "")})
    limite = (datetime.date.today() - datetime.timedelta(days=90)).isoformat()
    nov = [n for n in nov if n["d"] >= limite]

    agg = datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    json.dump({"v": 1, "aggiornato": agg, "fonte": BASE + "FitosanitariServlet", "n": len(tenuti), "righe": letti, "campi": campi, "p": tenuti},
              open(file_p, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    json.dump({"aggiornato": agg, "n": nov}, open(file_n, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    stati = {}
    for x in tenuti:
        stati[x[campi.index("stato")]] = stati.get(x[campi.index("stato")], 0) + 1
    log("salvati:", len(tenuti), "prodotti (autorizzati e revocati/scaduti dal", DAL + ")")
    log("con collegamento all'etichetta:", sum(1 for x in tenuti if x[campi.index("etUrl")]))
    log("stati:", json.dumps(stati, ensure_ascii=False))
    log("novità di oggi:", sum(1 for n in nov if n["d"] == oggi))
    log("esempi:")
    for x in tenuti[-3:]:
        log("  ", json.dumps(dict(zip(campi, x)), ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    finally:
        os.makedirs(CARTELLA, exist_ok=True)
        with open(os.path.join(CARTELLA, "diagnosi.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(diag) + "\n")
