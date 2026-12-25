from flask import render_template_string, session, redirect, url_for, jsonify

BASE="""<!doctype html><html lang="en-SG"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{t}} | LidaShield</title><link rel="stylesheet" href="/static/site.css"></head><body>
<div class="starfield-3d" id="starfield3d"><div class="stars-container" id="starsContainer"></div></div><div class="page">
<nav><b>LidaShield</b>{% for p,n in [('/','Home'),('/protection','Protection'),('/guardian','Guardian'),('/downloads','Downloads'),('/scanner','Scanner'),('/pricing','Pricing'),('/dashboard','Account')] %}<a href="{{p}}">{{n}}</a>{% endfor %}</nav>
<main><h1>{{h}}</h1>{{body|safe}}</main>
<footer>{% for p in ['contact','feedback','request-review','privacy','terms','disclaimer'] %}<a href="/{{p}}">{{p|replace('-',' ')|capitalize}}</a>{% endfor %}</footer></div>
<script src="/static/stars.js"></script><script src="/static/site.js"></script></body></html>"""

def rows(*r): return "".join(f'<div class="row"><h2>{a}</h2><p>{b}</p></div>' for a,b in r)
def form(*types):
    o="".join(f'<option value="{v}">{n}</option>' for v,n in types)
    return f'<form id="support"><select name="type">{o}</select><input name="email" type="email" placeholder="Your email" required><input name="url" placeholder="Website address (if relevant)"><input name="subject" placeholder="Subject"><textarea name="message" rows="6" placeholder="What happened? Never include passwords or OTPs." required></textarea><button class="btn">Send message</button></form><p id="out" role="status"></p><p>Or email <a href="mailto:support@lidashield.com">support@lidashield.com</a>.</p>'
def price():
    t=[("Monthly price","S$0","S$3","S$6"),("Website scanning","Unlimited","Unlimited","Unlimited"),("Automatic scam blocking*","Yes","Yes","Yes"),("Background protection*","Yes","Yes","Yes"),("Threat intelligence updates*","Yes","Yes","Yes"),("Protected devices","1","3","6"),("Guardian connections","1","Multiple","Multiple"),("Protection history","Basic","Longer","Extended"),("Enhanced explanations","No","Yes","Yes"),("Family dashboard","No","No","Yes"),("Priority Guardian alerts","No","No","Yes")]
    b="".join("<tr><th>"+r[0]+"</th>"+"".join(f"<td>{c}</td>" for c in r[1:])+"</tr>" for r in t[1:])
    return f'<label><input type="checkbox" id="yearly" style="display:inline;width:auto"> Pay yearly (save 20%)</label><div class="wrap"><table><tr><th></th><th>Free</th><th>Plus</th><th>Shield</th></tr><tr><th>Price</th><td>S$0</td><td data-m="S$3 a month" data-y="S$28.80 a year">S$3 a month</td><td data-m="S$6 a month" data-y="S$57.60 a year">S$6 a month</td></tr>{b}</table></div><p>*In development. Paid plans are not on sale yet. When they are, they will renew each month or year until cancelled.</p><button class="btn" disabled>Purchases open later</button>'

PAGES={
"/":("Home","Scam protection for you and your family",'<p>Check a suspicious link free, as often as you like. Automatic protection for Windows and Samsung Galaxy is in development.</p><a class="btn" href="/scanner">Check a link</a>'+rows(("Fake bank pages","A message says your account is locked and links to a copy of your bank’s site."),("Government impersonation","A page posing as a Singapore agency asks you to pay a fine."),("Parcel and shopping scams","A small “redelivery fee” or a too-cheap shop asks for your card details."))),
"/protection":("Automatic protection","Protection that works in the background",rows(("Known malicious websites","Checks links against recorded threats. Available in the scanner."),("Verified official websites","Helps tell the real site from a copy. In development."),("Brand impersonation","Spots pages posing as trusted organisations. In development."),("Independent website analysis","Examines sites not yet on any list. In development."),("Self-updating intelligence","Keeps threat records current. In development."),("Real-time blocking","Stops dangerous pages before they load. In development."))),
"/guardian":("Guardian protection","Look out for someone you love",rows(("Guardian alerts","Tells a trusted person about a threat, with consent. In development."),("Family devices","Manage protected devices together. In development."),("Protection status","See whether protection is on. In development."))),
"/downloads":("Downloads","Apps for Windows and Samsung Galaxy",rows(("Windows","Not yet available."),("Samsung Galaxy","Not yet available."))+'<button class="btn" disabled>Downloads coming later</button>'),
"/scanner":("Website scanner","Check a link before you open it",'<p>Free and unlimited.</p><form id="scan"><input id="url" placeholder="https://example.com" required><button class="btn">Check link</button></form><div id="out" role="status"></div>'),
"/pricing":("Pricing","Simple prices in Singapore dollars",price()),
"/contact":("Contact","How can we help?",form(("business","Technical, account, billing, refund or privacy"))),
"/feedback":("Feedback","Tell us what to improve",form(("feedback","Feedback"),("bug","Bug report"))),
"/request-review":("Request review","Did we get a website wrong?",form(("wrong_flag","Wrongly flagged"),("missed_scam","Missed scam"))),
"/privacy":("Privacy","Privacy",rows(("What we process","Your Google name, email and profile picture when you sign in; links you scan and their results; scan history for signed-in accounts; support messages."),("Service providers","Google (sign-in), Cloudflare (hosting) and Supabase (database)."),("Your choices","Under Singapore’s PDPA you may ask to access or correct your data, or withdraw consent. Email support@lidashield.com, including for deletion requests."),("Still being finalised","Retention periods, and device and Guardian data practices, will be published before those features launch."))),
"/terms":("Terms","Terms of use",rows(("Your account","Keep your Google account secure and use the service lawfully. Do not abuse or overload the scanner."),("Subscriptions","Paid plans are not yet sold. Renewal, cancellation, refund and software licence terms will be published before they are."),("Availability and rights","The service may change or be interrupted. Nothing here limits your rights under Singapore consumer law."))),
"/disclaimer":("Disclaimer","What a result means",rows(("No scanner catches everything","“Not verified” does not mean safe. A warning can also be wrong."),("Stay careful","Never share an OTP or password from a link you were sent. If money is at risk, call your bank at once. In Singapore you can call the ScamShield Helpline on 1799."))),
}

def init_pages(app, get_current_user):
    def view(t,h,b): return lambda: render_template_string(BASE,t=t,h=h,body=b)
    def dashboard():
        if not get_current_user():
            session["next_url"]="/dashboard"; return redirect(url_for("login"))
        empty=rows(("Subscription and billing","No paid subscription."),("Devices and protection","No devices registered. Apps are not yet available."),("Protection history","Nothing recorded yet."),("Guardians","No connections yet."),("Privacy and support",'<a href="/privacy">Privacy</a> · <a href="/contact">Contact support</a>'))
        return view("Account","Your account",'<p id="me">Loading…</p><h2>Scan history</h2><ul id="hist"></ul>'+empty+'<a href="/logout">Sign out</a>')()
    new={p:view(*v) for p,v in PAGES.items()}; new["/dashboard"]=dashboard
    old={r.rule:r.endpoint for r in app.url_map.iter_rules()}
    for p,f in new.items():
        if p in old: app.view_functions[old[p]]=f
        else: app.add_url_rule(p,"page_"+p,f)
    for rule,ep in old.items():
        if "checkout" in rule: app.view_functions[ep]=lambda **k:(jsonify(error="Purchases are not open yet."),503)
