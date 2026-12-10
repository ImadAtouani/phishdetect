"""Marques souvent imitées, avec leurs domaines officiels.

Liste courte et lisible, centrée sur les services visés en France : banques, administration,
livraison, grandes plateformes. Une marque absente de la liste n'est simplement pas comparée.
"""

# Services officiels où chacun peut publier sa propre page : être hébergé là ne garantit rien.
# Leurs sous-domaines sont concernés aussi (www.paypal.me).
USER_CONTENT_HOSTS = frozenset({
    "sites.google.com", "docs.google.com", "drive.google.com", "script.google.com", "usercontent.google.com",
    "forms.office.com", "sway.office.com", "onedrive.live.com", "paypal.me",
})
# Domaines dont chaque sous-domaine peut être une page personnelle (monsite.free.fr), sauf ceux-ci
USER_CONTENT_DOMAINS = {"free.fr": frozenset({"www", "mobile", "subscribe", "adsl", "assistance", "portail"})}

# nom affiché → domaines officiels (le premier donne le nom de référence comparé aux URL)
BRANDS: dict[str, tuple[str, ...]] = {
    "PayPal": ("paypal.com", "paypal.fr", "paypal.me"),
    "Apple": ("apple.com", "icloud.com", "apple.fr"),
    "Microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"),
    "Google": ("google.com", "google.fr", "gmail.com", "youtube.com"),
    "Amazon": ("amazon.com", "amazon.fr", "amazon.de", "amazon.co.uk", "amazon.es", "amazon.it"),
    "Netflix": ("netflix.com",),
    "Facebook": ("facebook.com", "fb.com", "messenger.com"),
    "Instagram": ("instagram.com",),
    "WhatsApp": ("whatsapp.com",),
    "LinkedIn": ("linkedin.com",),
    "Twitter / X": ("twitter.com", "x.com"),
    "Yahoo": ("yahoo.com", "yahoo.fr"),
    "Dropbox": ("dropbox.com",),
    "DocuSign": ("docusign.com", "docusign.net"),
    "Adobe": ("adobe.com",),
    "Spotify": ("spotify.com",),
    "Steam": ("steampowered.com", "steamcommunity.com"),
    "Discord": ("discord.com", "discord.gg"),
    "GitHub": ("github.com",),
    "Binance": ("binance.com",),
    "Coinbase": ("coinbase.com",),
    "eBay": ("ebay.com", "ebay.fr"),
    "Airbnb": ("airbnb.com", "airbnb.fr"),
    "Booking": ("booking.com",),
    "DHL": ("dhl.com", "dhl.fr"),
    "FedEx": ("fedex.com",),
    "La Poste": ("laposte.fr", "laposte.net"),
    "Colissimo": ("colissimo.fr",),
    "Chronopost": ("chronopost.fr",),
    "Mondial Relay": ("mondialrelay.fr",),
    "Ameli": ("ameli.fr",),
    "Impots.gouv": ("impots.gouv.fr",),
    "ANTS": ("ants.gouv.fr",),
    "France Connect": ("franceconnect.gouv.fr",),
    "Service-public": ("service-public.fr",),
    "CAF": ("caf.fr",),
    "BNP Paribas": ("bnpparibas.com", "mabanque.bnpparibas"),
    "Crédit Agricole": ("credit-agricole.fr", "credit-agricole.com"),
    "Société Générale": ("societegenerale.fr", "societegenerale.com"),
    "LCL": ("lcl.fr",),
    "La Banque Postale": ("labanquepostale.fr",),
    "Boursorama": ("boursorama.com", "boursobank.com"),
    "Crédit Mutuel": ("creditmutuel.fr",),
    "Caisse d'Épargne": ("caisse-epargne.fr",),
    "Orange": ("orange.fr", "orange.com"),
    "SFR": ("sfr.fr",),
    "Free": ("free.fr",),
    "Bouygues Telecom": ("bouyguestelecom.fr",),
    "EDF": ("edf.fr",),
    "Engie": ("engie.fr", "engie.com"),
    "SNCF": ("sncf-connect.com", "sncf.com"),
    "Leboncoin": ("leboncoin.fr",),
    "Vinted": ("vinted.fr", "vinted.com"),
    "Cdiscount": ("cdiscount.com",),
    "Fnac": ("fnac.com",),
    "Attijariwafa bank": ("attijariwafabank.com",),
}
