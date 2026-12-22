package extract

import (
	"strings"
	"sync"
)

// The location gazetteer (design §6.2): country and region names, matched with
// their exact capitalisation as whole words. GeoLite2 is out of scope. A name
// that is also an ordinary word or a person's or a US state's name is marked
// with a leading "?" and gets a lower confidence. Each line is
// "Canonical|alternate|alternate"; the stored value is the canonical name in
// lower case.
const gazetteerData = `
Afghanistan
Albania
Algeria
Andorra
Angola
Argentina
Armenia
Australia
Austria
Azerbaijan
Bahamas
Bahrain
Bangladesh
Barbados
Belarus
Belgium
Belize
Benin
Bhutan
Bolivia
Bosnia and Herzegovina|Bosnia
Botswana
Brazil
Brunei
Bulgaria
Burkina Faso
Burundi
Cambodia
Cameroon
Canada
Cape Verde
Central African Republic
?Chad
Chile
China|PRC|People's Republic of China
Colombia
Comoros
Congo|Democratic Republic of the Congo|DRC
Costa Rica
Croatia
?Cuba
Cyprus
Czech Republic|Czechia
Denmark
Djibouti
Dominican Republic
Ecuador
Egypt
El Salvador
Eritrea
Estonia
Eswatini
Ethiopia
Fiji
Finland
France
Gabon
Gambia
?Georgia
Germany
Ghana
Greece
Guatemala
Guinea
Guyana
Haiti
Honduras
Hong Kong
Hungary
Iceland
India
Indonesia
Iran
Iraq
Ireland
Israel
Italy
Ivory Coast|Cote d'Ivoire
Jamaica
Japan
?Jordan
Kazakhstan
Kenya
Kosovo
Kuwait
Kyrgyzstan
Laos
Latvia
Lebanon
Lesotho
Liberia
Libya
Liechtenstein
Lithuania
Luxembourg
Macau
Madagascar
Malawi
Malaysia
Maldives
Mali
Malta
Mauritania
Mauritius
Mexico
Moldova
Monaco
Mongolia
Montenegro
Morocco
Mozambique
Myanmar|Burma
Namibia
Nepal
Netherlands|Holland
New Zealand
Nicaragua
?Niger
Nigeria
North Korea|DPRK|Democratic People's Republic of Korea
North Macedonia
Norway
Oman
Pakistan
Palestine
Panama
Papua New Guinea
Paraguay
Peru
Philippines
Poland
Portugal
Qatar
Romania
Russia|Russian Federation
Rwanda
Saudi Arabia
Senegal
Serbia
Seychelles
Sierra Leone
Singapore
Slovakia
Slovenia
Somalia
South Africa
South Korea|Republic of Korea
South Sudan
Spain
Sri Lanka
Sudan
Suriname
Sweden
Switzerland
Syria
Taiwan
Tajikistan
Tanzania
Thailand
Togo
Trinidad and Tobago
Tunisia
?Turkey|Türkiye|Turkiye
Turkmenistan
Uganda
Ukraine
United Arab Emirates|UAE
United Kingdom|UK|U.K.|Great Britain|Britain
United States|USA|U.S.|United States of America
Uruguay
Uzbekistan
Venezuela
Vietnam|Viet Nam
Yemen
Zambia
Zimbabwe
Africa
Asia
Europe
North America
South America
Latin America
Central America
Middle East
Southeast Asia|South-East Asia
East Asia
Central Asia
South Asia
Eastern Europe
Western Europe
Northern Europe
Southern Europe
Oceania
Caribbean
Scandinavia
Balkans
Baltic States|Baltics
Persian Gulf
North Africa
Sub-Saharan Africa
Asia-Pacific|APAC
EMEA
European Union|EU
`

type place struct {
	name string
	conf float32
}

type gazetteer struct {
	ix     *actorIndex
	places []place
}

var (
	gazOnce sync.Once
	gaz     *gazetteer
)

// theGazetteer returns the gazetteer, built once from gazetteerData.
func theGazetteer() *gazetteer {
	gazOnce.Do(func() {
		g := &gazetteer{ix: &actorIndex{byFirst: map[string][]*aliasEntry{}, gap: " -_\u00a0\u2013\u2014'\u2019."}}
		for _, line := range strings.Split(strings.TrimSpace(gazetteerData), "\n") {
			conf := float32(0.4)
			if strings.HasPrefix(line, "?") {
				line, conf = line[1:], 0.25
			}
			names := strings.Split(line, "|")
			id := len(g.places)
			g.places = append(g.places, place{name: strings.ToLower(names[0]), conf: conf})
			for _, n := range names {
				toks := tokenize(n, 8)
				if len(toks) == 0 {
					continue
				}
				e := &aliasEntry{caseExact: true, actor: id}
				for _, t := range toks {
					e.toks = append(e.toks, t.lower)
					e.surf = append(e.surf, t.surface)
				}
				g.ix.byFirst[e.toks[0]] = append(g.ix.byFirst[e.toks[0]], e)
			}
		}
		gaz = g
	})
	return gaz
}
