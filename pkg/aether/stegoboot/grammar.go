package stegoboot

import (
	"errors"
	"fmt"
	"strings"
)

// LangProfile selects the natural-language cover grammar.
type LangProfile uint8

const (
	LangRussian LangProfile = iota
	LangEnglish
)

// String returns the language code ("ru" or "en").
func (l LangProfile) String() string {
	switch l {
	case LangRussian:
		return "ru"
	case LangEnglish:
		return "en"
	default:
		return "unknown"
	}
}

var (
	ErrInvalidGrammar = errors.New("stegoboot: invalid or ambiguous cover grammar")
	ErrParseFailed    = errors.New("stegoboot: failed to parse cover text under grammar")
)

// WeightedToken is a single cover token/phrase with a non-uniform grammar weight.
type WeightedToken struct {
	Text   string
	Weight uint32
}

// Slot represents a probabilistic choice point inside a sentence template.
type Slot struct {
	Name    string
	Options []WeightedToken
	Dist    *Distribution
}

// SentenceTemplate defines a structured natural-language sentence with alternating
// fixed literals and weighted probabilistic slots:
//
//	Literals[0] + Slots[0] + Literals[1] + Slots[1] + ... + Slots[k-1] + Literals[k]
type SentenceTemplate struct {
	Name     string
	Weight   uint32
	Literals []string
	Slots    []Slot
}

// TokenChoice records a single grammar state decision (stateID, dist, chosenIndex).
type TokenChoice struct {
	StateID string
	Dist    *Distribution
	Index   int
}

// Grammar is a deterministic, uniquely decodable probabilistic cover language model.
type Grammar struct {
	Lang         LangProfile
	Templates    []SentenceTemplate
	TemplateDist *Distribution
}

// NewGrammar builds and validates a deterministic cover grammar.
func NewGrammar(lang LangProfile, templates []SentenceTemplate) (*Grammar, error) {
	if len(templates) < 2 {
		return nil, fmt.Errorf("%w: need at least 2 sentence templates", ErrInvalidGrammar)
	}
	g := &Grammar{
		Lang:      lang,
		Templates: make([]SentenceTemplate, len(templates)),
	}
	tWeights := make([]uint32, len(templates))
	for i, tmpl := range templates {
		tCopy := SentenceTemplate{
			Name:     tmpl.Name,
			Weight:   tmpl.Weight,
			Literals: append([]string(nil), tmpl.Literals...),
			Slots:    make([]Slot, len(tmpl.Slots)),
		}
		if len(tCopy.Literals) != len(tCopy.Slots)+1 {
			return nil, fmt.Errorf("%w: template %q must have len(Literals)==len(Slots)+1", ErrInvalidGrammar, tCopy.Name)
		}
		for j, sl := range tmpl.Slots {
			opts := append([]WeightedToken(nil), sl.Options...)
			w := make([]uint32, len(opts))
			for k, opt := range opts {
				w[k] = opt.Weight
			}
			dist, err := NewDistribution(w)
			if err != nil {
				return nil, fmt.Errorf("%w: template %q slot %q: %v", ErrInvalidGrammar, tCopy.Name, sl.Name, err)
			}
			tCopy.Slots[j] = Slot{
				Name:    sl.Name,
				Options: opts,
				Dist:    dist,
			}
		}
		g.Templates[i] = tCopy
		tWeights[i] = tmpl.Weight
	}

	td, err := NewDistribution(tWeights)
	if err != nil {
		return nil, fmt.Errorf("%w: template distribution: %v", ErrInvalidGrammar, err)
	}
	g.TemplateDist = td

	if err := g.Validate(); err != nil {
		return nil, err
	}
	return g, nil
}

// Validate verifies that the grammar is 100% prefix-free and uniquely decodable
// with zero parsing ambiguity across every template and slot.
func (g *Grammar) Validate() error {
	for i, t1 := range g.Templates {
		if t1.Literals[0] == "" {
			return fmt.Errorf("%w: template %q has empty opening literal", ErrInvalidGrammar, t1.Name)
		}
		lastLit := t1.Literals[len(t1.Literals)-1]
		if !strings.HasSuffix(lastLit, ".") {
			return fmt.Errorf("%w: template %q final literal must end with '.'", ErrInvalidGrammar, t1.Name)
		}
		for j, t2 := range g.Templates {
			if i != j && strings.HasPrefix(t2.Literals[0], t1.Literals[0]) {
				return fmt.Errorf("%w: opener %q of %q is a prefix of %q (%q)",
					ErrInvalidGrammar, t1.Literals[0], t1.Name, t2.Literals[0], t2.Name)
			}
		}
		for sIdx, sl := range t1.Slots {
			nextLit := t1.Literals[sIdx+1]
			if nextLit == "" {
				return fmt.Errorf("%w: template %q slot %q followed by empty literal", ErrInvalidGrammar, t1.Name, sl.Name)
			}
			seen := make(map[string]struct{}, len(sl.Options))
			for _, opt := range sl.Options {
				if opt.Text == "" {
					return fmt.Errorf("%w: template %q slot %q has empty option", ErrInvalidGrammar, t1.Name, sl.Name)
				}
				if strings.Contains(opt.Text, ".") {
					return fmt.Errorf("%w: template %q slot %q option %q contains '.'", ErrInvalidGrammar, t1.Name, sl.Name, opt.Text)
				}
				if strings.Contains(opt.Text, nextLit) {
					return fmt.Errorf("%w: template %q slot %q option %q contains following literal %q",
						ErrInvalidGrammar, t1.Name, sl.Name, opt.Text, nextLit)
				}
				if _, dup := seen[opt.Text]; dup {
					return fmt.Errorf("%w: template %q slot %q duplicate option %q", ErrInvalidGrammar, t1.Name, sl.Name, opt.Text)
				}
				seen[opt.Text] = struct{}{}
			}
			// Check pairwise prefix ambiguity with nextLit appended.
			for a := range sl.Options {
				pa := sl.Options[a].Text + nextLit
				for b := range sl.Options {
					if a == b {
						continue
					}
					pb := sl.Options[b].Text + nextLit
					if strings.HasPrefix(pb, pa) {
						return fmt.Errorf("%w: template %q slot %q ambiguous options %q vs %q before %q",
							ErrInvalidGrammar, t1.Name, sl.Name, sl.Options[a].Text, sl.Options[b].Text, nextLit)
					}
				}
			}
		}
	}
	return nil
}

// GenerateSentence samples one complete natural-language sentence using enc and
// returns the rendered sentence plus the exact list of grammar decisions made.
func (g *Grammar) GenerateSentence(enc *ArithStegoEncoder) (string, []TokenChoice) {
	tIdx := enc.Sample(g.TemplateDist)
	tmpl := &g.Templates[tIdx]

	choices := make([]TokenChoice, 0, 1+len(tmpl.Slots))
	choices = append(choices, TokenChoice{
		StateID: "template",
		Dist:    g.TemplateDist,
		Index:   tIdx,
	})

	var sb strings.Builder
	sb.WriteString(tmpl.Literals[0])
	for i := range tmpl.Slots {
		sl := &tmpl.Slots[i]
		sIdx := enc.Sample(sl.Dist)
		choices = append(choices, TokenChoice{
			StateID: tmpl.Name + ":" + sl.Name,
			Dist:    sl.Dist,
			Index:   sIdx,
		})
		sb.WriteString(sl.Options[sIdx].Text)
		sb.WriteString(tmpl.Literals[i+1])
	}
	return sb.String(), choices
}

// Parse deterministically parses a cover text back into the exact sequence of
// TokenChoices generated by the grammar.
func (g *Grammar) Parse(coverText string) ([]TokenChoice, int, error) {
	rem := strings.TrimSpace(coverText)
	if rem == "" {
		return nil, 0, fmt.Errorf("%w: empty cover text", ErrParseFailed)
	}

	var choices []TokenChoice
	sentences := 0
	for len(rem) > 0 {
		// Match unique template opener.
		tIdx := -1
		for i := range g.Templates {
			if strings.HasPrefix(rem, g.Templates[i].Literals[0]) {
				tIdx = i
				break
			}
		}
		if tIdx < 0 {
			preview := rem
			if len(preview) > 48 {
				preview = preview[:48]
			}
			return nil, sentences, fmt.Errorf("%w: unrecognized sentence opener near %q", ErrParseFailed, preview)
		}

		tmpl := &g.Templates[tIdx]
		rem = rem[len(tmpl.Literals[0]):]
		choices = append(choices, TokenChoice{
			StateID: "template",
			Dist:    g.TemplateDist,
			Index:   tIdx,
		})

		for i := range tmpl.Slots {
			sl := &tmpl.Slots[i]
			nextLit := tmpl.Literals[i+1]
			matched := -1
			for optIdx, opt := range sl.Options {
				full := opt.Text + nextLit
				if strings.HasPrefix(rem, full) {
					matched = optIdx
					rem = rem[len(full):]
					break
				}
			}
			if matched < 0 {
				return nil, sentences, fmt.Errorf("%w: failed to match slot %s:%s", ErrParseFailed, tmpl.Name, sl.Name)
			}
			choices = append(choices, TokenChoice{
				StateID: tmpl.Name + ":" + sl.Name,
				Dist:    sl.Dist,
				Index:   matched,
			})
		}

		sentences++
		// Trim inter-sentence whitespace/newlines cleanly.
		rem = strings.TrimLeft(rem, " \t\r\n")
	}

	return choices, sentences, nil
}

// ExpectedBitsPerToken computes the exact analytical expected Shannon entropy
// per token H(T|S) weighted by the template probabilities.
func (g *Grammar) ExpectedBitsPerToken() float64 {
	var expBits, expTokens float64
	expBits += g.TemplateDist.Entropy()
	expTokens += 1.0
	for i := range g.Templates {
		pt := g.TemplateDist.Prob(i)
		for j := range g.Templates[i].Slots {
			expBits += pt * g.Templates[i].Slots[j].Dist.Entropy()
			expTokens += pt
		}
	}
	return expBits / expTokens
}

// NewDefaultGrammar returns the built-in Russian or English natural-language cover grammar.
func NewDefaultGrammar(lang LangProfile) (*Grammar, error) {
	switch lang {
	case LangRussian:
		return NewRussianGrammar()
	case LangEnglish:
		return NewEnglishGrammar()
	default:
		return nil, fmt.Errorf("%w: unsupported language profile %v", ErrInvalidGrammar, lang)
	}
}

// NewRussianGrammar returns a rich, non-uniform everyday Russian conversational cover grammar.
func NewRussianGrammar() (*Grammar, error) {
	templates := []SentenceTemplate{
		{
			Name:   "ru_coffee",
			Weight: 260,
			Literals: []string{
				"Сегодня ",
				" удалось зайти в ",
				", взять ",
				" и ",
				", а потом ",
				".",
			},
			Slots: []Slot{
				{Name: "time", Options: []WeightedToken{
					{"рано утром", 240}, {"перед работой", 200}, {"около девяти", 165},
					{"ближе к десяти", 135}, {"сразу после звонка", 110}, {"по дороге домой", 90},
					{"в начале дня", 75}, {"к полудню", 60}, {"почти случайно", 45}, {"как обычно", 35},
				}},
				{Name: "place", Options: []WeightedToken{
					{"новую кофейню", 250}, {"тихую пекарню", 205}, {"маленькое кафе", 170},
					{"соседний магазин", 140}, {"уютную чайную", 115}, {"лавку у метро", 95},
					{"кофейню на углу", 75}, {"пекарню у парка", 60}, {"буфет на первом этаже", 45}, {"кондитерскую рядом", 35},
				}},
				{Name: "drink", Options: []WeightedToken{
					{"горячий капучино", 260}, {"двойной эспрессо", 200}, {"свежий американо", 170},
					{"латте без сахара", 145}, {"крепкий раф", 115}, {"травяной чай", 95},
					{"какао с корицей", 75}, {"фильтр-кофе", 60}, {"зеленый чай", 50}, {"флэт уайт", 40},
				}},
				{Name: "pastry", Options: []WeightedToken{
					{"теплый круассан", 255}, {"свежую булочку", 205}, {"кусочек пирога", 165},
					{"яблочный штрудель", 135}, {"сырный сэндвич", 110}, {"миндальное печенье", 90},
					{"творожную запеканку", 70}, {"шоколадный маффин", 55}, {"овсяное печенье", 45}, {"бриошь с джемом", 35},
				}},
				{Name: "next", Options: []WeightedToken{
					{"спокойно дойти до офиса", 240}, {"созвониться с коллегами", 195}, {"почитать новости", 160},
					{"разобрать почту", 130}, {"прогуляться по скверу", 105}, {"поехать по делам", 85},
					{"вернуться домой", 65}, {"встретиться со знакомым", 50},
				}},
			},
		},
		{
			Name:   "ru_weather",
			Weight: 215,
			Literals: []string{
				"Погода ",
				" оказалась ",
				", но ",
				", поэтому ",
				" прошла ",
				".",
			},
			Slots: []Slot{
				{Name: "when", Options: []WeightedToken{
					{"за окном", 245}, {"в городе", 200}, {"в нашем районе", 165},
					{"ближе к вечеру", 135}, {"с самого утра", 110}, {"после полудня", 85},
					{"на этой неделе", 65}, {"к концу дня", 50},
				}},
				{Name: "desc", Options: []WeightedToken{
					{"довольно прохладной", 240}, {"неожиданно теплой", 200}, {"слегка пасмурной", 165},
					{"по-настоящему солнечной", 140}, {"немного ветреной", 115}, {"на удивление тихой", 90},
					{"свежей и ясной", 75}, {"пасмурной и сырой", 60}, {"мягкой и спокойной", 45}, {"почти весенней", 35},
				}},
				{Name: "contrast", Options: []WeightedToken{
					{"хотя бы без дождя", 250}, {"без резких порывов", 195}, {"зато воздух чистый", 165},
					{"зато без слякоти", 130}, {"небо быстро прояснилось", 105}, {"к обеду потеплело", 85},
					{"солнце все же выглянуло", 65}, {"тучи скоро разошлись", 50},
				}},
				{Name: "walk", Options: []WeightedToken{
					{"прогулка по парку", 240}, {"дорога пешком", 195}, {"поездка в центр", 160},
					{"короткая пробежка", 130}, {"прогулка вдоль набережной", 105}, {"поход до рынка", 80},
					{"встреча на улице", 65}, {"дорога домой", 50},
				}},
				{Name: "adv", Options: []WeightedToken{
					{"очень приятно", 245}, {"на удивление легко", 195}, {"совсем незаметно", 160},
					{"в отличном темпе", 130}, {"без всякой спешки", 105}, {"удивительно спокойно", 80},
					{"куда лучше ожидаемого", 60}, {"просто замечательно", 45},
				}},
			},
		},
		{
			Name:   "ru_evening",
			Weight: 185,
			Literals: []string{
				"Кстати, ",
				" хочется ",
				" и заодно ",
				", если ",
				".",
			},
			Slots: []Slot{
				{Name: "when", Options: []WeightedToken{
					{"сегодня вечером", 260}, {"завтра после работы", 205}, {"на этих выходных", 170},
					{"ближе к пятнице", 135}, {"в ближайшие дни", 110}, {"как только освобожусь", 85},
					{"в субботу вечером", 65}, {"чуть позже", 50},
				}},
				{Name: "main", Options: []WeightedToken{
					{"досмотреть новый сериал", 250}, {"почитать интересную книгу", 205}, {"разобрать старые заметки", 165},
					{"спокойно послушать музыку", 140}, {"сходить в кино", 115}, {"пересмотреть любимый фильм", 95},
					{"приготовить что-нибудь вкусное", 75}, {"наконец выспаться", 60}, {"навести порядок на столе", 45}, {"поиграть в настолки", 35},
				}},
				{Name: "extra", Options: []WeightedToken{
					{"позвонить родителям", 245}, {"написать старым друзьям", 195}, {"полить цветы на подоконнике", 160},
					{"проверить список покупок", 130}, {"заварить вкусный чай", 105}, {"обновить плейлист", 85},
					{"составить планы на неделю", 65}, {"просто отдохнуть от экрана", 50},
				}},
				{Name: "cond", Options: []WeightedToken{
					{"получится закончить все до семи", 240}, {"не появится срочных дел", 195}, {"не задержимся в дороге", 160},
					{"хватит сил после дня", 130}, {"удастся закрыть задачи вовремя", 105}, {"никто не отвлечет звонками", 85},
					{"все пойдет по плану", 65}, {"не придется никуда ехать", 50},
				}},
			},
		},
		{
			Name:   "ru_weekend",
			Weight: 155,
			Literals: []string{
				"На выходных ",
				" думаем ",
				", по пути купить ",
				" и провести время ",
				".",
			},
			Slots: []Slot{
				{Name: "who", Options: []WeightedToken{
					{"мы с друзьями", 255}, {"мы с семьей", 210}, {"ребята из отдела", 165},
					{"соседи по дому", 135}, {"мы вдвоем", 110}, {"старые знакомые", 85},
					{"наши родственники", 65}, {"мы небольшой компанией", 50},
				}},
				{Name: "trip", Options: []WeightedToken{
					{"съездить за город", 245}, {"выбраться в ботанический сад", 200}, {"сходить на выставку", 165},
					{"прогуляться по старому центру", 135}, {"заглянуть на ярмарку", 110}, {"посидеть в тихом ресторане", 85},
					{"поехать к озеру", 65}, {"сходить в музей", 50},
				}},
				{Name: "goods", Options: []WeightedToken{
					{"свежие фрукты", 245}, {"домашний хлеб", 195}, {"спелые ягоды", 160},
					{"вкусный сыр", 130}, {"ароматный кофе", 105}, {"зелень и овощи", 85},
					{"орехи и мед", 65}, {"теплую выпечку", 50},
				}},
				{Name: "manner", Options: []WeightedToken{
					{"без лишней суеты", 245}, {"в спокойной обстановке", 200}, {"на свежем воздухе", 165},
					{"в теплой компании", 130}, {"вдали от шума", 105}, {"с хорошим настроением", 85},
					{"не глядя на часы", 65}, {"максимально расслабленно", 50},
				}},
			},
		},
		{
			Name:   "ru_work",
			Weight: 130,
			Literals: []string{
				"На работе ",
				" наконец удалось ",
				", хотя ",
				", зато теперь ",
				".",
			},
			Slots: []Slot{
				{Name: "period", Options: []WeightedToken{
					{"с начала недели", 245}, {"за последние два дня", 200}, {"сегодня до обеда", 165},
					{"перед выходными", 135}, {"с самого понедельника", 110}, {"за это утро", 85},
					{"ближе к среде", 65}, {"к концу месяца", 50},
				}},
				{Name: "task", Options: []WeightedToken{
					{"закрыть сложную задачу", 245}, {"согласовать новый график", 200}, {"обновить документацию", 165},
					{"разобрать накопившиеся письма", 135}, {"закончить квартальный отчет", 110}, {"проверить все расчеты", 85},
					{"настроить рабочий стенд", 65}, {"подготовить презентацию", 50},
				}},
				{Name: "hurdle", Options: []WeightedToken{
					{"обсуждение немного затянулось", 240}, {"пару раз меняли сроки", 195}, {"сначала не хватало данных", 160},
					{"пришлось уточнять детали", 130}, {"коллеги долго согласовывали правки", 105}, {"календарь был плотно забит", 85},
					{"все шло медленнее обычного", 65}, {"возникло несколько вопросов", 50},
				}},
				{Name: "outcome", Options: []WeightedToken{
					{"стало гораздо спокойнее", 245}, {"можно выдохнуть", 200}, {"график снова выровнялся", 165},
					{"остаток недели будет легче", 130}, {"освободилось немного времени", 105}, {"план выглядит понятно", 85},
					{"команда довольна результатом", 65}, {"остались только мелочи", 50},
				}},
			},
		},
		{
			Name:   "ru_errand",
			Weight: 105,
			Literals: []string{
				"После обеда ",
				" возле ",
				", а потом ",
				", чтобы ",
				".",
			},
			Slots: []Slot{
				{Name: "errand", Options: []WeightedToken{
					{"нужно зайти в аптеку", 245}, {"надо забрать посылку", 205}, {"стоит заглянуть на почту", 165},
					{"придется заехать в строительный", 135}, {"хочу зайти в книжный", 110}, {"надо оплатить коммуналку", 85},
					{"нужно купить корм коту", 65}, {"стоит заглянуть в химчистку", 50},
				}},
				{Name: "landmark", Options: []WeightedToken{
					{"центральной площади", 245}, {"станции метро", 200}, {"главного перекрестка", 165},
					{"старого сквера", 135}, {"торгового центра", 110}, {"автобусной остановки", 85},
					{"соседнего квартала", 65}, {"городского рынка", 50},
				}},
				{Name: "followup", Options: []WeightedToken{
					{"захватить продуктов на ужин", 245}, {"зайти за свежим хлебом", 200}, {"выпить чашку чая", 165},
					{"вернуться домой пешком", 135}, {"немного пройтись по аллее", 110}, {"забрать вещи из ремонта", 85},
					{"заглянуть к знакомым", 65}, {"спокойно поехать домой", 50},
				}},
				{Name: "goal", Options: []WeightedToken{
					{"не откладывать на завтра", 245}, {"освободить весь вечер", 200}, {"не стоять потом в очереди", 165},
					{"успеть до закрытия", 135}, {"спокойно закрыть список дел", 110}, {"не возвращаться туда снова", 85},
					{"не тратить на это субботу", 65}, {"сразу все закончить", 50},
				}},
			},
		},
		{
			Name:   "ru_dinner",
			Weight: 85,
			Literals: []string{
				"Вечером ",
				" приготовить ",
				" и добавить ",
				", а к чаю ",
				".",
			},
			Slots: []Slot{
				{Name: "intent", Options: []WeightedToken{
					{"решили", 250}, {"хочется", 205}, {"планируем", 165},
					{"думаем", 135}, {"успели", 110}, {"попробуем", 85},
					{"снова захотелось", 65}, {"решили быстро", 50},
				}},
				{Name: "dish", Options: []WeightedToken{
					{"пасту с томатами", 250}, {"овощное рагу", 200}, {"крем-суп из тыквы", 165},
					{"курицу с картофелем", 140}, {"гречку с грибами", 115}, {"легкий салат", 90},
					{"запеченную рыбу", 75}, {"домашнюю пиццу", 60}, {"плов с овощами", 45}, {"теплый салат с сыром", 35},
				}},
				{Name: "addon", Options: []WeightedToken{
					{"свежую зелень", 245}, {"чесночный соус", 200}, {"оливковое масло", 165},
					{"хрустящие тосты", 135}, {"печеные овощи", 110}, {"лимонный сок", 85},
					{"ароматные специи", 65}, {"домашний соус", 50},
				}},
				{Name: "dessert", Options: []WeightedToken{
					{"испечь шарлотку", 245}, {"нарезать яблоки", 200}, {"достать медовик", 165},
					{"купить свежий зефир", 135}, {"поставить на стол варенье", 110}, {"взять темный шоколад", 85},
					{"подогреть сырники", 65}, {"нарезать апельсин", 50},
				}},
			},
		},
		{
			Name:   "ru_commute",
			Weight: 65,
			Literals: []string{
				"Утром ",
				" заняла ",
				", потому что ",
				", так что день начался ",
				".",
			},
			Slots: []Slot{
				{Name: "transit", Options: []WeightedToken{
					{"дорога на метро", 250}, {"поездка на автобусе", 200}, {"путь на электричке", 165},
					{"прогулка до остановки", 135}, {"поездка на трамвае", 110}, {"дорога на машине", 85},
					{"поездка на велосипеде", 65}, {"дорога через парк", 50},
				}},
				{Name: "duration", Options: []WeightedToken{
					{"всего двадцать минут", 245}, {"чуть больше получаса", 200}, {"примерно сорок минут", 165},
					{"на удивление мало времени", 135}, {"почти ровно полчаса", 110}, {"на десять минут меньше обычного", 85},
					{"около четверти часа", 65}, {"чуть дольше обычного", 50},
				}},
				{Name: "reason", Options: []WeightedToken{
					{"людей было совсем немного", 245}, {"светофоры работали слаженно", 200}, {"транспорт пришел сразу", 165},
					{"на улицах было свободно", 135}, {"дождь успел закончиться", 110}, {"пересадка прошла быстро", 85},
					{"пробок почти не было", 65}, {"вышел чуть раньше обычного", 50},
				}},
				{Name: "mood", Options: []WeightedToken{
					{"без лишней спешки", 245}, {"в отличном настроении", 200}, {"на редкость бодро", 165},
					{"спокойно и размеренно", 135}, {"с приятного запаса времени", 110}, {"очень продуктивно", 85},
					{"легко и комфортно", 65}, {"на позитивной ноте", 50},
				}},
			},
		},
	}
	return NewGrammar(LangRussian, templates)
}

// NewEnglishGrammar returns a rich, non-uniform everyday English conversational cover grammar.
func NewEnglishGrammar() (*Grammar, error) {
	templates := []SentenceTemplate{
		{
			Name:   "en_coffee",
			Weight: 260,
			Literals: []string{
				"Earlier ",
				" I stopped by ",
				", grabbed ",
				" and ",
				", then ",
				".",
			},
			Slots: []Slot{
				{Name: "time", Options: []WeightedToken{
					{"this morning", 245}, {"before work", 200}, {"around nine", 165},
					{"just before ten", 135}, {"right after a quick call", 110}, {"on the way downtown", 85},
					{"at the start of the day", 65}, {"around midday", 50}, {"almost by chance", 40}, {"as usual", 30},
				}},
				{Name: "place", Options: []WeightedToken{
					{"the corner bakery", 250}, {"that quiet coffee shop", 205}, {"the cafe near the station", 170},
					{"our neighborhood roaster", 140}, {"the little tea bar", 115}, {"the market stall", 90},
					{"the cafe by the park", 75}, {"the lobby espresso bar", 55}, {"the pastry shop nearby", 45}, {"the small bistro", 35},
				}},
				{Name: "drink", Options: []WeightedToken{
					{"a hot cappuccino", 255}, {"a double espresso", 205}, {"an oat latte", 170},
					{"a black americano", 140}, {"a flat white", 115}, {"some herbal tea", 90},
					{"a warm cocoa", 75}, {"a pour-over coffee", 60}, {"some green tea", 45}, {"a vanilla cold brew", 35},
				}},
				{Name: "pastry", Options: []WeightedToken{
					{"a warm croissant", 255}, {"a sesame bagel", 205}, {"a slice of apple pie", 165},
					{"a cinnamon roll", 135}, {"a toasted cheese sandwich", 110}, {"an almond cookie", 90},
					{"a blueberry muffin", 70}, {"a banana bread slice", 55}, {"a sourdough bun", 45}, {"a jam brioche", 35},
				}},
				{Name: "next", Options: []WeightedToken{
					{"walked calmly to the office", 240}, {"caught up with teammates", 195}, {"skimmed the morning news", 160},
					{"cleared out my inbox", 130}, {"strolled through the square", 105}, {"ran a couple errands", 85},
					{"headed back home", 65}, {"met a friend briefly", 50},
				}},
			},
		},
		{
			Name:   "en_weather",
			Weight: 215,
			Literals: []string{
				"The weather ",
				" felt ",
				", though ",
				", so ",
				" went ",
				".",
			},
			Slots: []Slot{
				{Name: "when", Options: []WeightedToken{
					{"outside", 245}, {"across town", 200}, {"in our neighborhood", 165},
					{"by late afternoon", 135}, {"since early morning", 110}, {"after noon", 85},
					{"all week", 65}, {"toward sunset", 50},
				}},
				{Name: "desc", Options: []WeightedToken{
					{"quite crisp", 240}, {"surprisingly mild", 200}, {"slightly overcast", 165},
					{"bright and sunny", 140}, {"a bit breezy", 115}, {"remarkably calm", 90},
					{"fresh and clear", 75}, {"cloudy yet pleasant", 60}, {"soft and cool", 45}, {"almost like spring", 35},
				}},
				{Name: "contrast", Options: []WeightedToken{
					{"at least it stayed dry", 250}, {"the wind settled down quickly", 195}, {"the air felt really clean", 165},
					{"the sidewalks stayed clear", 130}, {"the sky opened up soon", 105}, {"it warmed up by lunch", 85},
					{"the sun broke through anyway", 65}, {"the clouds drifted away", 50},
				}},
				{Name: "walk", Options: []WeightedToken{
					{"the walk through the park", 240}, {"the trip on foot", 195}, {"the quick errand downtown", 160},
					{"a short morning jog", 130}, {"the stroll along the river", 105}, {"the market visit", 80},
					{"our outdoor coffee chat", 65}, {"the walk home", 50},
				}},
				{Name: "adv", Options: []WeightedToken{
					{"really smoothly", 245}, {"remarkably well", 195}, {"faster than expected", 160},
					{"at an easy pace", 130}, {"without any rush", 105}, {"surprisingly nicely", 80},
					{"much better than planned", 60}, {"just wonderfully", 45},
				}},
			},
		},
		{
			Name:   "en_evening",
			Weight: 185,
			Literals: []string{
				"By the way, ",
				" I hope to ",
				" and also ",
				", provided ",
				".",
			},
			Slots: []Slot{
				{Name: "when", Options: []WeightedToken{
					{"later tonight", 260}, {"tomorrow after work", 205}, {"this weekend", 170},
					{"around Friday", 135}, {"sometime soon", 110}, {"once things slow down", 85},
					{"on Saturday evening", 65}, {"a bit later", 50},
				}},
				{Name: "main", Options: []WeightedToken{
					{"finish a mystery novel", 250}, {"catch up on that new series", 205}, {"organize my old notes", 165},
					{"listen to a full album", 140}, {"watch a classic film", 115}, {"cook something homemade", 95},
					{"get an early night", 75}, {"tidy up my desk", 60}, {"try a board game", 45}, {"sketch out travel ideas", 35},
				}},
				{Name: "extra", Options: []WeightedToken{
					{"call my parents", 245}, {"message old friends", 195}, {"water the houseplants", 160},
					{"check the grocery list", 130}, {"brew a pot of tea", 105}, {"refresh my playlist", 85},
					{"sketch next week's schedule", 65}, {"step away from screens", 50},
				}},
				{Name: "cond", Options: []WeightedToken{
					{"everything wraps up before seven", 240}, {"nothing urgent pops up", 195}, {"traffic stays light", 160},
					{"I still have enough energy", 130}, {"the last task closes on time", 105}, {"the evening stays quiet", 85},
					{"everything goes to plan", 65}, {"nobody needs a late favor", 50},
				}},
			},
		},
		{
			Name:   "en_weekend",
			Weight: 155,
			Literals: []string{
				"Over the weekend ",
				" might ",
				", pick up ",
				" along the way, and unwind ",
				".",
			},
			Slots: []Slot{
				{Name: "who", Options: []WeightedToken{
					{"a few friends and I", 255}, {"my family and I", 210}, {"folks from our team", 165},
					{"our neighbors", 135}, {"the two of us", 110}, {"some college friends", 85},
					{"a couple relatives", 65}, {"a small group of us", 50},
				}},
				{Name: "trip", Options: []WeightedToken{
					{"head out to the countryside", 245}, {"visit the botanical garden", 200}, {"check out a photo exhibit", 165},
					{"wander through the old quarter", 135}, {"browse the farmers market", 110}, {"try a quiet neighborhood bistro", 85},
					{"drive out to the lake", 65}, {"spend an hour at the museum", 50},
				}},
				{Name: "goods", Options: []WeightedToken{
					{"fresh seasonal fruit", 245}, {"warm artisan bread", 195}, {"ripe berries", 160},
					{"local farm cheese", 130}, {"whole coffee beans", 105}, {"crisp greens and herbs", 85},
					{"roasted nuts and honey", 65}, {"freshly baked pastries", 50},
				}},
				{Name: "manner", Options: []WeightedToken{
					{"without any hurry", 245}, {"in a quiet setting", 200}, {"out in the fresh air", 165},
					{"in great company", 130}, {"away from city noise", 105}, {"in really good spirits", 85},
					{"without checking the clock", 65}, {"as calmly as possible", 50},
				}},
			},
		},
		{
			Name:   "en_work",
			Weight: 130,
			Literals: []string{
				"At work ",
				" we finally managed to ",
				", even though ",
				", so now ",
				".",
			},
			Slots: []Slot{
				{Name: "period", Options: []WeightedToken{
					{"since Monday", 245}, {"over the last two days", 200}, {"before lunch today", 165},
					{"ahead of the weekend", 135}, {"early this week", 110}, {"during the morning block", 85},
					{"by midweek", 65}, {"near month end", 50},
				}},
				{Name: "task", Options: []WeightedToken{
					{"close a stubborn issue", 245}, {"agree on the new schedule", 200}, {"update the project docs", 165},
					{"clear the review queue", 135}, {"finish the quarterly summary", 110}, {"verify all the numbers", 85},
					{"stabilize the staging rig", 65}, {"polish the slide deck", 50},
				}},
				{Name: "hurdle", Options: []WeightedToken{
					{"the discussion ran slightly long", 240}, {"deadlines shifted twice", 195}, {"some numbers arrived late", 160},
					{"several details needed clarifying", 130}, {"approvals took extra rounds", 105}, {"the calendar looked packed", 85},
					{"things moved slower than usual", 65}, {"a few open questions came up", 50},
				}},
				{Name: "outcome", Options: []WeightedToken{
					{"the pace feels much calmer", 245}, {"everyone can breathe easier", 200}, {"the roadmap looks clean again", 165},
					{"the rest of the week looks light", 130}, {"a little breathing room opened up", 105}, {"the plan is crystal clear", 85},
					{"the whole group is happy", 65}, {"only small polish items remain", 50},
				}},
			},
		},
		{
			Name:   "en_errand",
			Weight: 105,
			Literals: []string{
				"After lunch ",
				" near ",
				", and then ",
				" so I can ",
				".",
			},
			Slots: []Slot{
				{Name: "errand", Options: []WeightedToken{
					{"I need to drop by the pharmacy", 245}, {"I should pick up a parcel", 205}, {"I want to visit the post office", 165},
					{"I ought to stop at the hardware store", 135}, {"I plan to browse the bookshop", 110}, {"I need to settle a quick bill", 85},
					{"I should grab some pet food", 65}, {"I want to collect dry cleaning", 50},
				}},
				{Name: "landmark", Options: []WeightedToken{
					{"the central square", 245}, {"the subway entrance", 200}, {"the main intersection", 165},
					{"the old park", 135}, {"the shopping arcade", 110}, {"the bus stop", 85},
					{"the next block over", 65}, {"the neighborhood market", 50},
				}},
				{Name: "followup", Options: []WeightedToken{
					{"grab groceries for dinner", 245}, {"pick up a fresh loaf", 200}, {"sit down for a quick tea", 165},
					{"walk back home", 135}, {"take a short loop through the park", 110}, {"collect a repaired watch", 85},
					{"wave hello to a friend", 65}, {"head straight home", 50},
				}},
				{Name: "goal", Options: []WeightedToken{
					{"avoid pushing it to tomorrow", 245}, {"keep the whole evening free", 200}, {"skip the late afternoon line", 165},
					{"make it before closing time", 135}, {"check everything off the list", 110}, {"avoid making a second trip", 85},
					{"keep Saturday wide open", 65}, {"wrap up every chore at once", 50},
				}},
			},
		},
		{
			Name:   "en_dinner",
			Weight: 85,
			Literals: []string{
				"Tonight ",
				" to make ",
				" topped with ",
				", plus ",
				" for dessert.",
			},
			Slots: []Slot{
				{Name: "intent", Options: []WeightedToken{
					{"we decided", 250}, {"I feel like trying", 205}, {"we plan", 165},
					{"I am thinking", 135}, {"we managed", 110}, {"we want", 85},
					{"I suddenly wanted", 65}, {"we agreed quickly", 50},
				}},
				{Name: "dish", Options: []WeightedToken{
					{"tomato basil pasta", 250}, {"roasted vegetable stew", 200}, {"creamy pumpkin soup", 165},
					{"herb chicken and potatoes", 140}, {"mushroom rice pilaf", 115}, {"a crisp garden salad", 90},
					{"baked lemon salmon", 75}, {"homemade flatbread pizza", 60}, {"warm lentil curry", 45}, {"grilled halloumi bowls", 35},
				}},
				{Name: "addon", Options: []WeightedToken{
					{"fresh chopped herbs", 245}, {"garlic yogurt sauce", 200}, {"extra virgin olive oil", 165},
					{"crunchy toasted bread", 135}, {"charred peppers", 110}, {"a squeeze of lemon", 85},
					{"toasted pine nuts", 65}, {"a light house dressing", 50},
				}},
				{Name: "dessert", Options: []WeightedToken{
					{"warm apple crumble", 245}, {"sliced honeycrisp apples", 200}, {"a small honey cake", 165},
					{"fresh vanilla meringues", 135}, {"berry compote", 110}, {"a square of dark chocolate", 85},
					{"sweet ricotta pancakes", 65}, {"fresh orange slices", 50},
				}},
			},
		},
		{
			Name:   "en_commute",
			Weight: 65,
			Literals: []string{
				"This morning ",
				" took ",
				", mainly because ",
				", leaving the day off to ",
				".",
			},
			Slots: []Slot{
				{Name: "transit", Options: []WeightedToken{
					{"the subway ride", 250}, {"the bus trip", 200}, {"the commuter train", 165},
					{"the walk to the stop", 135}, {"the tram ride", 110}, {"the short drive", 85},
					{"the bike ride", 65}, {"the shortcut through the park", 50},
				}},
				{Name: "duration", Options: []WeightedToken{
					{"barely twenty minutes", 245}, {"just over half an hour", 200}, {"around forty minutes", 165},
					{"surprisingly little time", 135}, {"almost exactly thirty minutes", 110}, {"ten minutes less than usual", 85},
					{"about a quarter hour", 65}, {"a little longer than usual", 50},
				}},
				{Name: "reason", Options: []WeightedToken{
					{"the platforms were nearly empty", 245}, {"every traffic light turned green", 200}, {"the train pulled in right away", 165},
					{"the avenues stayed wide open", 135}, {"the drizzle had already stopped", 110}, {"the transfer went seamlessly", 85},
					{"there was hardly any congestion", 65}, {"I stepped out a few minutes early", 50},
				}},
				{Name: "mood", Options: []WeightedToken{
					{"an unhurried start", 245}, {"a cheerful beginning", 200}, {"a remarkably energetic start", 165},
					{"a calm and steady rhythm", 135}, {"a welcome buffer of time", 110}, {"a very productive footing", 85},
					{"an easy comfortable stride", 65}, {"a bright positive note", 50},
				}},
			},
		},
	}
	return NewGrammar(LangEnglish, templates)
}
