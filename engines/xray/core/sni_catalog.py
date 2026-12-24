"""Curated worldwide TLS 1.3 + HTTP/2 Reality SNI catalog, VPS geo-location & batch verifier."""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

DEFAULT_TARGET = "www.microsoft.com:443"

# Curated worldwide SNI targets across Global Anycast + 54 countries (Europe, Asia, Middle East, Americas, Oceania, Africa).
# `pq`: True when target typically serves a large certificate chain suitable for Xray ML-DSA-65 (Quantum-Safe) verification.
SNI_CATALOG: list[dict[str, Any]] = [
    # --- Global Anycast Giants (29) ---
    {"host": "www.microsoft.com", "name": "Microsoft", "region": "Global", "country": "GLB", "group": "microsoft", "pq": True},
    {"host": "www.bing.com", "name": "Bing", "region": "Global", "country": "GLB", "group": "microsoft", "pq": True},
    {"host": "dl.google.com", "name": "Google", "region": "Global", "country": "GLB", "group": "google", "pq": True},
    {"host": "www.google.com", "name": "Google Web", "region": "Global", "country": "GLB", "group": "google", "pq": True},
    {"host": "fonts.gstatic.com", "name": "Google Fonts", "region": "Global", "country": "GLB", "group": "google", "pq": True},
    {"host": "www.amazon.com", "name": "Amazon", "region": "Global", "country": "GLB", "group": "amazon", "pq": True},
    {"host": "aws.amazon.com", "name": "AWS", "region": "Global", "country": "GLB", "group": "amazon", "pq": True},
    {"host": "www.nvidia.com", "name": "Nvidia", "region": "Global", "country": "GLB", "group": "nvidia", "pq": True},
    {"host": "www.samsung.com", "name": "Samsung", "region": "Global", "country": "GLB", "group": "samsung", "pq": True},
    {"host": "www.sony.com", "name": "Sony", "region": "Global", "country": "GLB", "group": "sony", "pq": True},
    {"host": "www.oracle.com", "name": "Oracle", "region": "Global", "country": "GLB", "group": "oracle", "pq": True},
    {"host": "www.ibm.com", "name": "IBM", "region": "Global", "country": "GLB", "group": "ibm", "pq": True},
    {"host": "www.yahoo.com", "name": "Yahoo", "region": "Global", "country": "GLB", "group": "yahoo", "pq": True},
    {"host": "www.spotify.com", "name": "Spotify", "region": "Global", "country": "GLB", "group": "spotify", "pq": True},
    {"host": "www.wikipedia.org", "name": "Wikipedia", "region": "Global", "country": "GLB", "group": "wikimedia", "pq": True},
    {"host": "www.mozilla.org", "name": "Mozilla", "region": "Global", "country": "GLB", "group": "mozilla", "pq": True},
    {"host": "www.ubuntu.com", "name": "Ubuntu", "region": "Global", "country": "GLB", "group": "canonical", "pq": True},
    {"host": "www.debian.org", "name": "Debian", "region": "Global", "country": "GLB", "group": "debian", "pq": True},
    {"host": "www.docker.com", "name": "Docker", "region": "Global", "country": "GLB", "group": "docker", "pq": True},
    {"host": "www.gitlab.com", "name": "GitLab", "region": "Global", "country": "GLB", "group": "gitlab", "pq": True},
    {"host": "www.intel.com", "name": "Intel", "region": "Global", "country": "GLB", "group": "intel", "pq": True},
    {"host": "www.adobe.com", "name": "Adobe", "region": "Global", "country": "GLB", "group": "adobe", "pq": True},
    {"host": "www.zoom.us", "name": "Zoom", "region": "Global", "country": "GLB", "group": "zoom", "pq": True},
    {"host": "www.apple.com", "name": "Apple", "region": "Global", "country": "GLB", "group": "apple", "pq": False},
    {"host": "swdist.apple.com", "name": "Apple CDN", "region": "Global", "country": "GLB", "group": "apple", "pq": False},
    {"host": "www.icloud.com", "name": "iCloud", "region": "Global", "country": "GLB", "group": "apple", "pq": False},
    {"host": "www.cloudflare.com", "name": "Cloudflare", "region": "Global", "country": "GLB", "group": "cloudflare", "pq": False},
    {"host": "www.amd.com", "name": "AMD", "region": "Global", "country": "GLB", "group": "amd", "pq": False},
    {"host": "www.github.com", "name": "GitHub", "region": "Global", "country": "GLB", "group": "github", "pq": False},

    # --- Europe ---
    # Germany (DE)
    {"host": "www.bmw.com", "name": "BMW", "region": "Germany", "country": "DE", "group": "bmw", "pq": True},
    {"host": "www.mercedes-benz.com", "name": "Mercedes", "region": "Germany", "country": "DE", "group": "mercedes", "pq": True},
    {"host": "www.adidas.com", "name": "Adidas", "region": "Germany", "country": "DE", "group": "adidas", "pq": True},
    {"host": "www.hetzner.com", "name": "Hetzner", "region": "Germany", "country": "DE", "group": "hetzner", "pq": False},
    {"host": "www.siemens.com", "name": "Siemens", "region": "Germany", "country": "DE", "group": "siemens", "pq": False},
    {"host": "www.dhl.com", "name": "DHL", "region": "Germany", "country": "DE", "group": "dhl", "pq": False},
    {"host": "www.sap.com", "name": "SAP", "region": "Germany", "country": "DE", "group": "sap", "pq": True},
    {"host": "www.bosch.com", "name": "Bosch", "region": "Germany", "country": "DE", "group": "bosch", "pq": True},
    {"host": "www.telekom.de", "name": "Telekom DE", "region": "Germany", "country": "DE", "group": "telekom", "pq": True},
    {"host": "www.zalando.de", "name": "Zalando", "region": "Germany", "country": "DE", "group": "zalando", "pq": True},
    # France (FR)
    {"host": "www.scaleway.com", "name": "Scaleway", "region": "France", "country": "FR", "group": "scaleway", "pq": True},
    {"host": "www.renault.fr", "name": "Renault", "region": "France", "country": "FR", "group": "renault", "pq": True},
    {"host": "www.airbus.com", "name": "Airbus", "region": "France", "country": "FR", "group": "airbus", "pq": False},
    {"host": "www.ovhcloud.com", "name": "OVHcloud", "region": "France", "country": "FR", "group": "ovh", "pq": True},
    {"host": "www.orange.fr", "name": "Orange FR", "region": "France", "country": "FR", "group": "orange", "pq": True},
    {"host": "www.lvmh.com", "name": "LVMH", "region": "France", "country": "FR", "group": "lvmh", "pq": True},
    {"host": "www.decathlon.fr", "name": "Decathlon", "region": "France", "country": "FR", "group": "decathlon", "pq": True},
    # Netherlands (NL)
    {"host": "www.klm.com", "name": "KLM", "region": "Netherlands", "country": "NL", "group": "klm", "pq": True},
    {"host": "www.leaseweb.com", "name": "Leaseweb", "region": "Netherlands", "country": "NL", "group": "leaseweb", "pq": True},
    {"host": "www.bol.com", "name": "Bol NL", "region": "Netherlands", "country": "NL", "group": "bol", "pq": True},
    {"host": "www.asml.com", "name": "ASML", "region": "Netherlands", "country": "NL", "group": "asml", "pq": False},
    {"host": "www.booking.com", "name": "Booking", "region": "Netherlands", "country": "NL", "group": "booking", "pq": False},
    {"host": "www.philips.nl", "name": "Philips", "region": "Netherlands", "country": "NL", "group": "philips", "pq": True},
    {"host": "www.adyen.com", "name": "Adyen", "region": "Netherlands", "country": "NL", "group": "adyen", "pq": True},
    {"host": "www.ing.nl", "name": "ING NL", "region": "Netherlands", "country": "NL", "group": "ing", "pq": True},
    # United Kingdom (GB)
    {"host": "www.bbc.co.uk", "name": "BBC UK", "region": "United Kingdom", "country": "GB", "group": "bbc", "pq": False},
    {"host": "www.gov.uk", "name": "GOV.UK", "region": "United Kingdom", "country": "GB", "group": "govuk", "pq": True},
    {"host": "www.vodafone.co.uk", "name": "Vodafone UK", "region": "United Kingdom", "country": "GB", "group": "vodafone", "pq": True},
    {"host": "www.arm.com", "name": "ARM", "region": "United Kingdom", "country": "GB", "group": "arm", "pq": True},
    {"host": "www.reuters.com", "name": "Reuters", "region": "United Kingdom", "country": "GB", "group": "reuters", "pq": True},
    {"host": "www.bt.com", "name": "BT UK", "region": "United Kingdom", "country": "GB", "group": "bt", "pq": True},
    # Finland (FI)
    {"host": "www.finnair.com", "name": "Finnair", "region": "Finland", "country": "FI", "group": "finnair", "pq": True},
    {"host": "www.kone.com", "name": "KONE", "region": "Finland", "country": "FI", "group": "kone", "pq": True},
    {"host": "www.yle.fi", "name": "YLE FI", "region": "Finland", "country": "FI", "group": "yle", "pq": True},
    {"host": "www.nokia.com", "name": "Nokia", "region": "Finland", "country": "FI", "group": "nokia", "pq": False},
    {"host": "www.elisa.fi", "name": "Elisa FI", "region": "Finland", "country": "FI", "group": "elisa", "pq": True},
    {"host": "www.upcloud.com", "name": "UpCloud", "region": "Finland", "country": "FI", "group": "upcloud", "pq": True},
    # Sweden (SE)
    {"host": "www.volvocars.com", "name": "Volvo", "region": "Sweden", "country": "SE", "group": "volvo", "pq": False},
    {"host": "www.ikea.com", "name": "IKEA", "region": "Sweden", "country": "SE", "group": "ikea", "pq": False},
    {"host": "www.ericsson.com", "name": "Ericsson", "region": "Sweden", "country": "SE", "group": "ericsson", "pq": True},
    {"host": "www.scania.com", "name": "Scania", "region": "Sweden", "country": "SE", "group": "scania", "pq": True},
    {"host": "www.klarna.com", "name": "Klarna", "region": "Sweden", "country": "SE", "group": "klarna", "pq": True},
    # Switzerland (CH)
    {"host": "www.logitech.com", "name": "Logitech", "region": "Switzerland", "country": "CH", "group": "logitech", "pq": True},
    {"host": "www.swiss.com", "name": "SWISS", "region": "Switzerland", "country": "CH", "group": "swiss", "pq": True},
    {"host": "www.nestle.com", "name": "Nestle", "region": "Switzerland", "country": "CH", "group": "nestle", "pq": True},
    {"host": "www.ubs.com", "name": "UBS", "region": "Switzerland", "country": "CH", "group": "ubs", "pq": True},
    {"host": "www.infomaniak.com", "name": "Infomaniak", "region": "Switzerland", "country": "CH", "group": "infomaniak", "pq": True},
    # Austria (AT)
    {"host": "www.redbull.com", "name": "Red Bull", "region": "Austria", "country": "AT", "group": "redbull", "pq": True},
    {"host": "www.a1.net", "name": "A1 AT", "region": "Austria", "country": "AT", "group": "a1", "pq": True},
    {"host": "www.orf.at", "name": "ORF AT", "region": "Austria", "country": "AT", "group": "orf", "pq": True},
    {"host": "www.austrian.com", "name": "Austrian", "region": "Austria", "country": "AT", "group": "austrian", "pq": True},
    # Italy (IT)
    {"host": "www.ferrari.com", "name": "Ferrari", "region": "Italy", "country": "IT", "group": "ferrari", "pq": True},
    {"host": "www.aruba.it", "name": "Aruba IT", "region": "Italy", "country": "IT", "group": "aruba", "pq": True},
    {"host": "www.tim.it", "name": "TIM IT", "region": "Italy", "country": "IT", "group": "tim", "pq": True},
    {"host": "www.eni.com", "name": "Eni", "region": "Italy", "country": "IT", "group": "eni", "pq": True},
    {"host": "www.pirelli.com", "name": "Pirelli", "region": "Italy", "country": "IT", "group": "pirelli", "pq": True},
    # Spain (ES)
    {"host": "www.telefonica.com", "name": "Telefonica", "region": "Spain", "country": "ES", "group": "telefonica", "pq": True},
    {"host": "www.zara.com", "name": "Zara", "region": "Spain", "country": "ES", "group": "zara", "pq": True},
    {"host": "www.iberia.com", "name": "Iberia", "region": "Spain", "country": "ES", "group": "iberia", "pq": True},
    {"host": "www.bbva.com", "name": "BBVA", "region": "Spain", "country": "ES", "group": "bbva", "pq": True},
    {"host": "www.elpais.com", "name": "El Pais", "region": "Spain", "country": "ES", "group": "elpais", "pq": True},
    # Poland (PL)
    {"host": "www.allegro.pl", "name": "Allegro", "region": "Poland", "country": "PL", "group": "allegro", "pq": True},
    {"host": "www.onet.pl", "name": "Onet PL", "region": "Poland", "country": "PL", "group": "onet", "pq": True},
    {"host": "www.orange.pl", "name": "Orange PL", "region": "Poland", "country": "PL", "group": "orange", "pq": True},
    {"host": "www.cdprojekt.com", "name": "CD Projekt", "region": "Poland", "country": "PL", "group": "cdprojekt", "pq": True},
    {"host": "www.inpost.pl", "name": "InPost", "region": "Poland", "country": "PL", "group": "inpost", "pq": True},
    # Czechia (CZ)
    {"host": "www.seznam.cz", "name": "Seznam", "region": "Czechia", "country": "CZ", "group": "seznam", "pq": True},
    {"host": "www.skoda-auto.com", "name": "Skoda", "region": "Czechia", "country": "CZ", "group": "skoda", "pq": True},
    {"host": "www.avast.com", "name": "Avast", "region": "Czechia", "country": "CZ", "group": "avast", "pq": True},
    {"host": "www.alza.cz", "name": "Alza CZ", "region": "Czechia", "country": "CZ", "group": "alza", "pq": True},
    # Ireland (IE)
    {"host": "www.ryanair.com", "name": "Ryanair", "region": "Ireland", "country": "IE", "group": "ryanair", "pq": True},
    {"host": "www.aerlingus.com", "name": "Aer Lingus", "region": "Ireland", "country": "IE", "group": "aerlingus", "pq": True},
    {"host": "www.rte.ie", "name": "RTE IE", "region": "Ireland", "country": "IE", "group": "rte", "pq": True},
    {"host": "www.eir.ie", "name": "Eir IE", "region": "Ireland", "country": "IE", "group": "eir", "pq": True},
    # Belgium (BE)
    {"host": "www.proximus.be", "name": "Proximus", "region": "Belgium", "country": "BE", "group": "proximus", "pq": True},
    {"host": "www.brusselsairlines.com", "name": "Brussels Air", "region": "Belgium", "country": "BE", "group": "brussels", "pq": True},
    {"host": "www.kbc.be", "name": "KBC BE", "region": "Belgium", "country": "BE", "group": "kbc", "pq": True},
    {"host": "www.telenet.be", "name": "Telenet", "region": "Belgium", "country": "BE", "group": "telenet", "pq": True},
    # Norway (NO)
    {"host": "www.telenor.com", "name": "Telenor", "region": "Norway", "country": "NO", "group": "telenor", "pq": True},
    {"host": "www.equinor.com", "name": "Equinor", "region": "Norway", "country": "NO", "group": "equinor", "pq": True},
    {"host": "www.nrk.no", "name": "NRK NO", "region": "Norway", "country": "NO", "group": "nrk", "pq": True},
    {"host": "www.norwegian.com", "name": "Norwegian", "region": "Norway", "country": "NO", "group": "norwegian", "pq": True},
    # Denmark (DK)
    {"host": "www.lego.com", "name": "LEGO", "region": "Denmark", "country": "DK", "group": "lego", "pq": True},
    {"host": "www.maersk.com", "name": "Maersk", "region": "Denmark", "country": "DK", "group": "maersk", "pq": True},
    {"host": "www.novonordisk.com", "name": "Novo Nordisk", "region": "Denmark", "country": "DK", "group": "novo", "pq": True},
    {"host": "www.dr.dk", "name": "DR DK", "region": "Denmark", "country": "DK", "group": "dr", "pq": True},
    # Portugal (PT)
    {"host": "www.flytap.com", "name": "TAP Air", "region": "Portugal", "country": "PT", "group": "tap", "pq": True},
    {"host": "www.meo.pt", "name": "MEO PT", "region": "Portugal", "country": "PT", "group": "meo", "pq": True},
    {"host": "www.nos.pt", "name": "NOS PT", "region": "Portugal", "country": "PT", "group": "nos", "pq": True},
    {"host": "www.edp.com", "name": "EDP PT", "region": "Portugal", "country": "PT", "group": "edp", "pq": True},
    # Romania (RO)
    {"host": "www.emag.ro", "name": "eMAG RO", "region": "Romania", "country": "RO", "group": "emag", "pq": True},
    {"host": "www.digi.ro", "name": "Digi RO", "region": "Romania", "country": "RO", "group": "digi", "pq": True},
    {"host": "www.bitdefender.com", "name": "Bitdefender", "region": "Romania", "country": "RO", "group": "bitdefender", "pq": True},
    {"host": "www.uipath.com", "name": "UiPath", "region": "Romania", "country": "RO", "group": "uipath", "pq": True},
    # Bulgaria (BG)
    {"host": "www.a1.bg", "name": "A1 BG", "region": "Bulgaria", "country": "BG", "group": "a1bg", "pq": True},
    {"host": "www.vivacom.bg", "name": "Vivacom", "region": "Bulgaria", "country": "BG", "group": "vivacom", "pq": True},
    {"host": "www.siteground.com", "name": "SiteGround", "region": "Bulgaria", "country": "BG", "group": "siteground", "pq": True},
    # Estonia (EE)
    {"host": "www.bolt.eu", "name": "Bolt", "region": "Estonia", "country": "EE", "group": "bolt", "pq": True},
    {"host": "www.wise.com", "name": "Wise", "region": "Estonia", "country": "EE", "group": "wise", "pq": True},
    {"host": "www.telia.ee", "name": "Telia EE", "region": "Estonia", "country": "EE", "group": "telia", "pq": True},
    {"host": "www.err.ee", "name": "ERR EE", "region": "Estonia", "country": "EE", "group": "err", "pq": True},
    # Latvia (LV)
    {"host": "www.airbaltic.com", "name": "airBaltic", "region": "Latvia", "country": "LV", "group": "airbaltic", "pq": True},
    {"host": "www.lmt.lv", "name": "LMT LV", "region": "Latvia", "country": "LV", "group": "lmt", "pq": True},
    {"host": "www.mikrotik.com", "name": "MikroTik", "region": "Latvia", "country": "LV", "group": "mikrotik", "pq": True},
    # Lithuania (LT)
    {"host": "www.telia.lt", "name": "Telia LT", "region": "Lithuania", "country": "LT", "group": "telialt", "pq": True},
    {"host": "www.vinted.com", "name": "Vinted", "region": "Lithuania", "country": "LT", "group": "vinted", "pq": True},
    {"host": "www.hostinger.com", "name": "Hostinger", "region": "Lithuania", "country": "LT", "group": "hostinger", "pq": True},
    {"host": "www.lrt.lt", "name": "LRT LT", "region": "Lithuania", "country": "LT", "group": "lrt", "pq": True},
    # Luxembourg (LU)
    {"host": "www.post.lu", "name": "POST LU", "region": "Luxembourg", "country": "LU", "group": "postlu", "pq": True},
    {"host": "www.rtl.lu", "name": "RTL LU", "region": "Luxembourg", "country": "LU", "group": "rtllu", "pq": True},
    {"host": "www.ses.com", "name": "SES", "region": "Luxembourg", "country": "LU", "group": "ses", "pq": True},
    # Greece (GR)
    {"host": "www.cosmote.gr", "name": "Cosmote", "region": "Greece", "country": "GR", "group": "cosmote", "pq": True},
    {"host": "www.aegeanair.com", "name": "Aegean Air", "region": "Greece", "country": "GR", "group": "aegean", "pq": True},
    {"host": "www.skroutz.gr", "name": "Skroutz", "region": "Greece", "country": "GR", "group": "skroutz", "pq": True},
    # Hungary (HU)
    {"host": "www.telekom.hu", "name": "Telekom HU", "region": "Hungary", "country": "HU", "group": "telekomhu", "pq": True},
    {"host": "www.wizzair.com", "name": "Wizz Air", "region": "Hungary", "country": "HU", "group": "wizzair", "pq": True},
    {"host": "www.otpbank.hu", "name": "OTP Bank", "region": "Hungary", "country": "HU", "group": "otp", "pq": True},
    # Turkey (TR)
    {"host": "www.turkishairlines.com", "name": "Turkish Air", "region": "Turkey", "country": "TR", "group": "thy", "pq": True},
    {"host": "www.turkcell.com.tr", "name": "Turkcell", "region": "Turkey", "country": "TR", "group": "turkcell", "pq": True},
    {"host": "www.trendyol.com", "name": "Trendyol", "region": "Turkey", "country": "TR", "group": "trendyol", "pq": True},
    {"host": "www.hepsiburada.com", "name": "Hepsiburada", "region": "Turkey", "country": "TR", "group": "hepsi", "pq": True},

    # --- Asia & Middle East ---
    # UAE (AE)
    {"host": "www.emirates.com", "name": "Emirates", "region": "UAE", "country": "AE", "group": "emirates", "pq": True},
    {"host": "www.etihad.com", "name": "Etihad", "region": "UAE", "country": "AE", "group": "etihad", "pq": True},
    {"host": "www.etisalat.ae", "name": "e& Etisalat", "region": "UAE", "country": "AE", "group": "etisalat", "pq": True},
    {"host": "www.du.ae", "name": "du UAE", "region": "UAE", "country": "AE", "group": "du", "pq": True},
    {"host": "www.noon.com", "name": "Noon", "region": "UAE", "country": "AE", "group": "noon", "pq": True},
    {"host": "www.emaar.com", "name": "Emaar", "region": "UAE", "country": "AE", "group": "emaar", "pq": True},
    # Singapore (SG)
    {"host": "www.grab.com", "name": "Grab", "region": "Singapore", "country": "SG", "group": "grab", "pq": True},
    {"host": "www.singaporeair.com", "name": "Singapore Air", "region": "Singapore", "country": "SG", "group": "sia", "pq": True},
    {"host": "www.singtel.com", "name": "Singtel", "region": "Singapore", "country": "SG", "group": "singtel", "pq": True},
    {"host": "www.dbs.com.sg", "name": "DBS SG", "region": "Singapore", "country": "SG", "group": "dbs", "pq": True},
    {"host": "www.shopee.sg", "name": "Shopee SG", "region": "Singapore", "country": "SG", "group": "shopee", "pq": True},
    {"host": "www.sea.com", "name": "Sea Ltd", "region": "Singapore", "country": "SG", "group": "sea", "pq": True},
    # Japan (JP)
    {"host": "www.toyota.com", "name": "Toyota", "region": "Japan", "country": "JP", "group": "toyota", "pq": True},
    {"host": "www.canon.com", "name": "Canon", "region": "Japan", "country": "JP", "group": "canon", "pq": True},
    {"host": "www.nintendo.co.jp", "name": "Nintendo", "region": "Japan", "country": "JP", "group": "nintendo", "pq": True},
    {"host": "www.rakuten.co.jp", "name": "Rakuten", "region": "Japan", "country": "JP", "group": "rakuten", "pq": True},
    {"host": "www.softbank.jp", "name": "SoftBank", "region": "Japan", "country": "JP", "group": "softbank", "pq": True},
    {"host": "www.ntt.com", "name": "NTT JP", "region": "Japan", "country": "JP", "group": "ntt", "pq": True},
    # South Korea (KR)
    {"host": "www.naver.com", "name": "Naver", "region": "South Korea", "country": "KR", "group": "naver", "pq": True},
    {"host": "www.kakao.com", "name": "Kakao", "region": "South Korea", "country": "KR", "group": "kakao", "pq": True},
    {"host": "www.lg.com", "name": "LG", "region": "South Korea", "country": "KR", "group": "lg", "pq": True},
    {"host": "www.hyundai.com", "name": "Hyundai", "region": "South Korea", "country": "KR", "group": "hyundai", "pq": True},
    {"host": "www.koreanair.com", "name": "Korean Air", "region": "South Korea", "country": "KR", "group": "koreanair", "pq": True},
    # Hong Kong (HK)
    {"host": "www.cathaypacific.com", "name": "Cathay Pacific", "region": "Hong Kong", "country": "HK", "group": "cathay", "pq": True},
    {"host": "www.hkex.com.hk", "name": "HKEX", "region": "Hong Kong", "country": "HK", "group": "hkex", "pq": True},
    {"host": "www.hkt.com", "name": "HKT", "region": "Hong Kong", "country": "HK", "group": "hkt", "pq": True},
    {"host": "www.scmp.com", "name": "SCMP", "region": "Hong Kong", "country": "HK", "group": "scmp", "pq": True},
    # Taiwan (TW)
    {"host": "www.asus.com", "name": "ASUS", "region": "Taiwan", "country": "TW", "group": "asus", "pq": True},
    {"host": "www.acer.com", "name": "Acer", "region": "Taiwan", "country": "TW", "group": "acer", "pq": True},
    {"host": "www.tsmc.com", "name": "TSMC", "region": "Taiwan", "country": "TW", "group": "tsmc", "pq": True},
    {"host": "www.msi.com", "name": "MSI", "region": "Taiwan", "country": "TW", "group": "msi", "pq": True},
    {"host": "www.gigabyte.com", "name": "Gigabyte", "region": "Taiwan", "country": "TW", "group": "gigabyte", "pq": True},
    # India (IN)
    {"host": "www.airtel.in", "name": "Airtel IN", "region": "India", "country": "IN", "group": "airtel", "pq": True},
    {"host": "www.jio.com", "name": "Jio IN", "region": "India", "country": "IN", "group": "jio", "pq": True},
    {"host": "www.tcs.com", "name": "TCS", "region": "India", "country": "IN", "group": "tcs", "pq": True},
    {"host": "www.infosys.com", "name": "Infosys", "region": "India", "country": "IN", "group": "infosys", "pq": True},
    {"host": "www.zoho.com", "name": "Zoho", "region": "India", "country": "IN", "group": "zoho", "pq": True},
    # China (CN)
    {"host": "www.alibabagroup.com", "name": "Alibaba", "region": "China", "country": "CN", "group": "alibaba", "pq": True},
    {"host": "www.tencent.com", "name": "Tencent", "region": "China", "country": "CN", "group": "tencent", "pq": True},
    {"host": "www.baidu.com", "name": "Baidu", "region": "China", "country": "CN", "group": "baidu", "pq": True},
    {"host": "www.mi.com", "name": "Xiaomi", "region": "China", "country": "CN", "group": "xiaomi", "pq": True},
    {"host": "www.huawei.com", "name": "Huawei", "region": "China", "country": "CN", "group": "huawei", "pq": True},
    {"host": "www.lenovo.com", "name": "Lenovo", "region": "China", "country": "CN", "group": "lenovo", "pq": True},
    # Malaysia (MY)
    {"host": "www.airasia.com", "name": "AirAsia", "region": "Malaysia", "country": "MY", "group": "airasia", "pq": True},
    {"host": "www.petronas.com", "name": "Petronas", "region": "Malaysia", "country": "MY", "group": "petronas", "pq": True},
    {"host": "www.maxis.com.my", "name": "Maxis MY", "region": "Malaysia", "country": "MY", "group": "maxis", "pq": True},
    # Indonesia (ID)
    {"host": "www.telkomsel.com", "name": "Telkomsel", "region": "Indonesia", "country": "ID", "group": "telkomsel", "pq": True},
    {"host": "www.gojek.com", "name": "Gojek", "region": "Indonesia", "country": "ID", "group": "gojek", "pq": True},
    {"host": "www.tokopedia.com", "name": "Tokopedia", "region": "Indonesia", "country": "ID", "group": "tokopedia", "pq": True},
    # Thailand (TH)
    {"host": "www.ais.th", "name": "AIS TH", "region": "Thailand", "country": "TH", "group": "ais", "pq": True},
    {"host": "www.thaiairways.com", "name": "Thai Airways", "region": "Thailand", "country": "TH", "group": "thai", "pq": True},
    {"host": "www.true.th", "name": "True TH", "region": "Thailand", "country": "TH", "group": "true", "pq": True},
    # Vietnam (VN)
    {"host": "www.viettel.com.vn", "name": "Viettel", "region": "Vietnam", "country": "VN", "group": "viettel", "pq": True},
    {"host": "www.fpt.com.vn", "name": "FPT VN", "region": "Vietnam", "country": "VN", "group": "fpt", "pq": True},
    {"host": "www.vinfastauto.com", "name": "VinFast", "region": "Vietnam", "country": "VN", "group": "vinfast", "pq": True},
    # Saudi Arabia (SA)
    {"host": "www.stc.com.sa", "name": "stc SA", "region": "Saudi Arabia", "country": "SA", "group": "stc", "pq": True},
    {"host": "www.saudia.com", "name": "Saudia", "region": "Saudi Arabia", "country": "SA", "group": "saudia", "pq": True},
    {"host": "www.aramco.com", "name": "Aramco", "region": "Saudi Arabia", "country": "SA", "group": "aramco", "pq": True},
    # Qatar (QA)
    {"host": "www.qatarairways.com", "name": "Qatar Air", "region": "Qatar", "country": "QA", "group": "qatar", "pq": True},
    {"host": "www.ooredoo.qa", "name": "Ooredoo", "region": "Qatar", "country": "QA", "group": "ooredoo", "pq": True},
    {"host": "www.aljazeera.com", "name": "Al Jazeera", "region": "Qatar", "country": "QA", "group": "aljazeera", "pq": True},
    # Kazakhstan (KZ)
    {"host": "www.kaspi.kz", "name": "Kaspi KZ", "region": "Kazakhstan", "country": "KZ", "group": "kaspi", "pq": True},
    {"host": "www.airastana.com", "name": "Air Astana", "region": "Kazakhstan", "country": "KZ", "group": "astana", "pq": True},
    {"host": "www.kcell.kz", "name": "Kcell KZ", "region": "Kazakhstan", "country": "KZ", "group": "kcell", "pq": True},

    # --- Americas & Oceania ---
    # United States (US)
    {"host": "www.ebay.com", "name": "eBay", "region": "United States", "country": "US", "group": "ebay", "pq": True},
    {"host": "www.paypal.com", "name": "PayPal", "region": "United States", "country": "US", "group": "paypal", "pq": True},
    {"host": "www.qualcomm.com", "name": "Qualcomm", "region": "United States", "country": "US", "group": "qualcomm", "pq": True},
    {"host": "www.cisco.com", "name": "Cisco", "region": "United States", "country": "US", "group": "cisco", "pq": True},
    {"host": "www.salesforce.com", "name": "Salesforce", "region": "United States", "country": "US", "group": "salesforce", "pq": True},
    {"host": "www.dell.com", "name": "Dell", "region": "United States", "country": "US", "group": "dell", "pq": True},
    {"host": "www.tesla.com", "name": "Tesla", "region": "United States", "country": "US", "group": "tesla", "pq": False},
    {"host": "www.netflix.com", "name": "Netflix", "region": "United States", "country": "US", "group": "netflix", "pq": False},
    # Canada (CA)
    {"host": "www.shopify.com", "name": "Shopify", "region": "Canada", "country": "CA", "group": "shopify", "pq": True},
    {"host": "www.aircanada.com", "name": "Air Canada", "region": "Canada", "country": "CA", "group": "aircanada", "pq": True},
    {"host": "www.bell.ca", "name": "Bell CA", "region": "Canada", "country": "CA", "group": "bell", "pq": True},
    {"host": "www.rbc.com", "name": "RBC CA", "region": "Canada", "country": "CA", "group": "rbc", "pq": True},
    {"host": "www.telus.com", "name": "Telus", "region": "Canada", "country": "CA", "group": "telus", "pq": True},
    # Brazil (BR)
    {"host": "www.globo.com", "name": "Globo BR", "region": "Brazil", "country": "BR", "group": "globo", "pq": True},
    {"host": "www.mercadolivre.com.br", "name": "MercadoLivre", "region": "Brazil", "country": "BR", "group": "mlbr", "pq": True},
    {"host": "www.nubank.com.br", "name": "Nubank", "region": "Brazil", "country": "BR", "group": "nubank", "pq": True},
    {"host": "www.itau.com.br", "name": "Itau BR", "region": "Brazil", "country": "BR", "group": "itau", "pq": True},
    # Mexico (MX)
    {"host": "www.telmex.com", "name": "Telmex", "region": "Mexico", "country": "MX", "group": "telmex", "pq": True},
    {"host": "www.aeromexico.com", "name": "Aeromexico", "region": "Mexico", "country": "MX", "group": "aeromexico", "pq": True},
    {"host": "www.mercadolibre.com.mx", "name": "MercadoLibre MX", "region": "Mexico", "country": "MX", "group": "mlmx", "pq": True},
    # Argentina (AR)
    {"host": "www.mercadolibre.com.ar", "name": "MercadoLibre AR", "region": "Argentina", "country": "AR", "group": "mlar", "pq": True},
    {"host": "www.lanacion.com.ar", "name": "La Nacion", "region": "Argentina", "country": "AR", "group": "lanacion", "pq": True},
    {"host": "www.personal.com.ar", "name": "Personal AR", "region": "Argentina", "country": "AR", "group": "personal", "pq": True},
    # Chile (CL)
    {"host": "www.latamairlines.com", "name": "LATAM", "region": "Chile", "country": "CL", "group": "latam", "pq": True},
    {"host": "www.entel.cl", "name": "Entel CL", "region": "Chile", "country": "CL", "group": "entel", "pq": True},
    {"host": "www.falabella.com", "name": "Falabella", "region": "Chile", "country": "CL", "group": "falabella", "pq": True},
    # Australia (AU)
    {"host": "www.telstra.com.au", "name": "Telstra", "region": "Australia", "country": "AU", "group": "telstra", "pq": True},
    {"host": "www.qantas.com", "name": "Qantas", "region": "Australia", "country": "AU", "group": "qantas", "pq": True},
    {"host": "www.atlassian.com", "name": "Atlassian", "region": "Australia", "country": "AU", "group": "atlassian", "pq": True},
    {"host": "www.canva.com", "name": "Canva", "region": "Australia", "country": "AU", "group": "canva", "pq": True},
    {"host": "www.commbank.com.au", "name": "CommBank", "region": "Australia", "country": "AU", "group": "commbank", "pq": True},
    # New Zealand (NZ)
    {"host": "www.spark.co.nz", "name": "Spark NZ", "region": "New Zealand", "country": "NZ", "group": "spark", "pq": True},
    {"host": "www.airnewzealand.co.nz", "name": "Air NZ", "region": "New Zealand", "country": "NZ", "group": "airnz", "pq": True},
    {"host": "www.xero.com", "name": "Xero", "region": "New Zealand", "country": "NZ", "group": "xero", "pq": True},

    # --- Africa ---
    # South Africa (ZA)
    {"host": "www.vodacom.co.za", "name": "Vodacom ZA", "region": "South Africa", "country": "ZA", "group": "vodacom", "pq": True},
    {"host": "www.mtn.co.za", "name": "MTN ZA", "region": "South Africa", "country": "ZA", "group": "mtn", "pq": True},
    {"host": "www.takealot.com", "name": "Takealot", "region": "South Africa", "country": "ZA", "group": "takealot", "pq": True},
    {"host": "www.standardbank.co.za", "name": "Standard Bank", "region": "South Africa", "country": "ZA", "group": "stdbank", "pq": True},
    # Egypt (EG)
    {"host": "www.egyptair.com", "name": "EgyptAir", "region": "Egypt", "country": "EG", "group": "egyptair", "pq": True},
    {"host": "www.te.eg", "name": "WE Egypt", "region": "Egypt", "country": "EG", "group": "teeg", "pq": True},
    {"host": "www.vodafone.com.eg", "name": "Vodafone EG", "region": "Egypt", "country": "EG", "group": "vodaeg", "pq": True},
    # Nigeria (NG)
    {"host": "www.mtn.ng", "name": "MTN NG", "region": "Nigeria", "country": "NG", "group": "mtnng", "pq": True},
    {"host": "www.flutterwave.com", "name": "Flutterwave", "region": "Nigeria", "country": "NG", "group": "flutterwave", "pq": True},
    {"host": "www.paystack.com", "name": "Paystack", "region": "Nigeria", "country": "NG", "group": "paystack", "pq": True},
    # Kenya (KE)
    {"host": "www.safaricom.co.ke", "name": "Safaricom", "region": "Kenya", "country": "KE", "group": "safaricom", "pq": True},
    {"host": "www.kenya-airways.com", "name": "Kenya Air", "region": "Kenya", "country": "KE", "group": "kenyaair", "pq": True},
    {"host": "www.nation.africa", "name": "Nation Africa", "region": "Kenya", "country": "KE", "group": "nation", "pq": True},
    # Morocco (MA)
    {"host": "www.royalairmaroc.com", "name": "Royal Air Maroc", "region": "Morocco", "country": "MA", "group": "ram", "pq": True},
    {"host": "www.iam.ma", "name": "Maroc Telecom", "region": "Morocco", "country": "MA", "group": "iam", "pq": True},
    {"host": "www.inwi.ma", "name": "inwi MA", "region": "Morocco", "country": "MA", "group": "inwi", "pq": True},
]

SNI_SHORT_NAMES: dict[str, str] = {e["host"]: e["name"] for e in SNI_CATALOG}
COUNTRY_CODE_TO_REGION: dict[str, str] = {
    e["country"]: e["region"]
    for e in SNI_CATALOG
    if e.get("country") and e["country"] != "GLB"
}
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

_VPS_LOC_CACHE: tuple[float, dict[str, Any]] | None = None
_VPS_LOC_TTL = 3600.0


def sanitize_target(raw: str) -> str:
    """Normalize a Reality target into `host:port` (defaults to port 443)."""
    val = (raw or "").strip().lower()
    val = re.sub(r"^https?://", "", val).split("/")[0].strip()
    if not val:
        return DEFAULT_TARGET
    if ":" in val:
        host, port_s = val.rsplit(":", 1)
        host = host.strip()
        try:
            p = int(port_s)
            if not (1 <= p <= 65535):
                p = 443
        except ValueError:
            p = 443
    else:
        host, p = val, 443
    if not host or "." not in host or not _HOST_RE.match(host):
        return DEFAULT_TARGET
    return f"{host}:{p}"


def sni_short_name(target: str) -> str:
    """Convert a Reality SNI target (e.g. `www.amazon.nl:443`) into a crisp short brand name."""
    host = (target or "").split(":")[0].strip().lower()
    if host in SNI_SHORT_NAMES:
        return SNI_SHORT_NAMES[host]
    cleaned = re.sub(r"^(www|dl|cdn|m|api|static|assets|swdist|fonts)\.", "", host)
    label = cleaned.split(".")[0] if cleaned else "Reality"
    if not label:
        return "Reality"
    if len(label) <= 3 and label.isalpha():
        return label.upper()
    return label.capitalize()


def _detect_native_vps_ip() -> str:
    """Detect the VPS's real public IPv4 (bypassing WARP when possible)."""
    try:
        r = subprocess.run(
            ["ip", "-4", "route", "show", "table", "main"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        eth = ""
        for line in (r.stdout or "").splitlines():
            if line.startswith("default"):
                parts = line.split()
                if "dev" in parts:
                    idx = parts.index("dev")
                    if idx + 1 < len(parts):
                        eth = parts[idx + 1]
                        break
        if eth:
            r2 = subprocess.run(
                ["curl", "--interface", eth, "-4", "-fsSL", "--max-time", "3", "https://api.ipify.org"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            ip = (r2.stdout or "").strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                return ip
            r3 = subprocess.run(
                ["ip", "-4", "addr", "show", "dev", eth, "scope", "global"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            m = re.search(r"inet\s+(\d{1,3}(?:\.\d{1,3}){3})/", r3.stdout or "")
            if m:
                return m.group(1)
    except Exception:
        pass
    return ""


def country_code_to_flag(code: str) -> str:
    """Convert an ISO-2 country code (e.g. 'FR', 'DE') into its Unicode flag emoji ('🇫🇷', '🇩🇪')."""
    cc = (code or "").strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        return ""
    return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))


def default_inbound_remark(
    dest: str,
    vps_loc: dict[str, Any] | None = None,
    transport: str = "raw",
) -> str:
    """Build a crisp default inbound remark: `🇫🇷 Paris - Apple` (falls back cleanly if offline)."""
    brand = sni_short_name(dest)
    loc = vps_loc if vps_loc is not None else detect_vps_location()
    if loc and loc.get("ok"):
        flag = country_code_to_flag(str(loc.get("country_code") or ""))
        place = str(loc.get("city") or loc.get("country") or "").strip()
        if flag and place:
            return f"{flag} {place} - {brand}"
        if place:
            return f"{place} - {brand}"
    tag = "XHTTP" if str(transport).lower() == "xhttp" else "Reality"
    return f"{brand} · {tag}"


def detect_vps_location(public_ip: str = "", force: bool = False) -> dict[str, Any]:
    """Detect the VPS's physical country & matched SNI catalog region (cached 1h)."""
    global _VPS_LOC_CACHE
    now = time.time()
    if not force and _VPS_LOC_CACHE and (now - _VPS_LOC_CACHE[0]) < _VPS_LOC_TTL:
        return dict(_VPS_LOC_CACHE[1])

    if not force and (os.environ.get("BF_SKIP_GEOIP") == "1" or os.environ.get("PYTEST_CURRENT_TEST")):
        return {
            "ok": False,
            "ip": (public_ip or "").strip(),
            "country_code": "",
            "country": "",
            "city": "",
            "region": "Global",
        }

    ip = (public_ip or "").strip()
    if not ip or ip in {"127.0.0.1", "localhost"}:
        ip = _detect_native_vps_ip()

    result: dict[str, Any] = {
        "ok": False,
        "ip": ip,
        "country_code": "",
        "country": "",
        "city": "",
        "region": "Global",
    }

    urls = (
        [f"https://ipwho.is/{ip}", f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city"]
        if ip
        else ["https://ipwho.is/", "http://ip-api.com/json/?fields=status,query,country,countryCode,city"]
    )
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "BlueFalcon-UI/1.20"})
            with urllib.request.urlopen(req, timeout=2.8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            cc = str(data.get("country_code") or data.get("countryCode") or "").strip().upper()
            cname = str(data.get("country") or "").strip()
            city = str(data.get("city") or "").strip()
            q_ip = str(data.get("ip") or data.get("query") or ip).strip()
            if cc:
                matched_region = COUNTRY_CODE_TO_REGION.get(cc, "Global")
                result = {
                    "ok": True,
                    "ip": q_ip,
                    "country_code": cc,
                    "country": cname or matched_region,
                    "city": city,
                    "region": matched_region,
                }
                break
        except Exception:
            continue

    _VPS_LOC_CACHE = (now, dict(result))
    return result


def verify_sni_target(target: str, timeout: float = 3.0) -> dict[str, Any]:
    """Verify from this VPS that a target supports TLS 1.3 + HTTP/2 (ALPN h2) for Reality."""
    norm = sanitize_target(target)
    host, port_s = norm.rsplit(":", 1)
    port = int(port_s)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass

    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                alpn = tls_sock.selected_alpn_protocol() or ""
                ver = tls_sock.version() or ""
                cert_der = tls_sock.getpeercert(binary_form=True) or b""
                chain_bytes = len(cert_der)
                if hasattr(tls_sock, "get_verified_chain"):
                    try:
                        chain_bytes = sum(len(c) for c in (tls_sock.get_verified_chain() or [])) or chain_bytes
                    except Exception:
                        pass
                pq_ready = bool(chain_bytes >= 3200 if chain_bytes > len(cert_der) else len(cert_der) >= 1200)
                ok = (ver == "TLSv1.3") and (alpn == "h2")
                return {
                    "ok": ok,
                    "target": norm,
                    "host": host,
                    "tls_version": ver,
                    "alpn": alpn,
                    "latency_ms": ms,
                    "cert_bytes": chain_bytes,
                    "pq_ready": pq_ready,
                    "message": (
                        f"Verified TLS 1.3 + h2 ({ms} ms)"
                        if ok
                        else f"Connected ({ver or 'unknown'}, ALPN: {alpn or 'none'}) — TLS 1.3 + h2 required"
                    ),
                }
    except Exception as exc:
        return {
            "ok": False,
            "target": norm,
            "host": host,
            "tls_version": "",
            "alpn": "",
            "latency_ms": None,
            "cert_bytes": 0,
            "pq_ready": False,
            "message": f"Unreachable: {exc}",
        }


def verify_sni_batch(
    targets: list[str],
    timeout: float = 2.5,
    max_workers: int = 20,
) -> dict[str, dict[str, Any]]:
    """Verify multiple candidate SNIs in parallel from the VPS (TLS 1.3 + h2 + VPS latency + cert size)."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in targets[:120]:
        norm = sanitize_target(str(raw))
        host = norm.split(":")[0]
        if host not in seen:
            seen.add(host)
            cleaned.append(norm)
    if not cleaned:
        return {}

    results: dict[str, dict[str, Any]] = {}
    workers = min(max(1, int(max_workers)), len(cleaned), 24)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        fut_map = {ex.submit(verify_sni_target, t, timeout): t.split(":")[0] for t in cleaned}
        for fut in as_completed(fut_map):
            host = fut_map[fut]
            try:
                results[host] = fut.result()
            except Exception as exc:
                results[host] = {
                    "ok": False,
                    "target": f"{host}:443",
                    "host": host,
                    "tls_version": "",
                    "alpn": "",
                    "latency_ms": None,
                    "cert_bytes": 0,
                    "pq_ready": False,
                    "message": f"Error: {exc}",
                }
    return results


def get_region_and_global_candidates(region: str = "Global") -> list[str]:
    """Return unique SNI hostnames combining the VPS's own country region AND Global."""
    reg = str(region or "Global").strip() or "Global"
    regional = [e["host"] for e in SNI_CATALOG if e["region"] == reg]
    global_list = [e["host"] for e in SNI_CATALOG if e["region"] == "Global"]
    return list(dict.fromkeys(regional + global_list))


def select_best_snis(
    region: str = "Global",
    count: int = 1,
    verified_results: dict[str, dict[str, Any]] | None = None,
    timeout: float = 2.5,
) -> list[str]:
    """Scan both VPS country + Global SNIs and return the top `count` fastest verified hosts."""
    need = max(1, min(25, int(count or 1)))
    candidates = get_region_and_global_candidates(region)
    res_map = verified_results if verified_results is not None else verify_sni_batch(candidates, timeout=timeout)
    verified: list[tuple[float, str]] = []
    if isinstance(res_map, dict):
        for host, info in res_map.items():
            if info and info.get("ok"):
                lat = float(info.get("latency_ms") if info.get("latency_ms") is not None else 250.0)
                verified.append((lat, host))
    verified.sort(key=lambda x: x[0])
    chosen = [h for _, h in verified[:need]]
    for cand in candidates:
        if len(chosen) >= need:
            break
        if cand not in chosen:
            chosen.append(cand)
    return chosen[:need] or ["www.microsoft.com"]
