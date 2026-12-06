# Lahja-arvonta

Perheen joululahja-arvonta. Kaikki lisäävät nimensä, järjestäjä painaa "Tee arvonta",
ja jokainen näkee vain oman lahjansaajansa kirjautumalla nimellä ja omalla koodillaan.
Kokonaislistaa ei näe kukaan, ei järjestäjäkään:
jokaisen tulos salataan hänen omalla koodillaan.

## Renderiin

1. Puske tämä kansio GitHubiin.
2. Render: **New → Blueprint** ja valitse repo. `render.yaml` luo sivun ja ilmaisen tietokannan.
3. Kun Render kysyy `ADMIN_CODE`, keksi järjestäjän koodi (esim. `TONTTU24`).
4. Jaa sivun osoite (`https://lahja-arvonta-xxxx.onrender.com`) perheelle.

Ilmainen sivu nukahtaa, jos sitä ei käytetä hetkeen. Ensimmäinen avaus voi silloin kestää
puoli minuuttia. Tiedot säilyvät tietokannassa. Renderin ilmainen tietokanta on voimassa
30 päivää, mikä riittää yhteen jouluun.

## Paikallisesti

```
npm install
npm start
```
