// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package portal

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

type formField struct {
	Name     string
	Type     string
	Value    string
	checked  bool
	required bool
}

type portalForm struct {
	action      string
	method      string
	enctype     string
	fields      []formField
	submitCount int
	text        string
}

type portalLink struct {
	target string
	text   string
}

type portalPage struct {
	forms []portalForm
	links []portalLink
	text  string
}

var (
	socialRE        = regexp.MustCompile(`(?i)(google.*sign.?in|facebook.*login|sign.?in with|accounts\.google\.com|facebook\.com/dialog|\boauth\b|\bsaml\b|openid)`)
	roomCodeRE      = regexp.MustCompile(`(?i)(room.?number|room.?no|access.?code|voucher)`)
	captchaRE       = regexp.MustCompile(`(?i)\b(captcha|recaptcha|hcaptcha|turnstile)\b`)
	otpRE           = regexp.MustCompile(`(?i)\b(otp|2fa|mfa|one[- ]time (code|passcode|password)|verification code|sms code)\b`)
	paymentRE       = regexp.MustCompile(`(?i)\b(payment|purchase|checkout|billing|credit card|debit card|card number|cvv|cvc|iban)\b`)
	acceptTermsRE   = regexp.MustCompile(`(?i)((accept|agree).{0,80}(terms|conditions)|(terms|conditions).{0,80}(accept|agree))`)
	freeAccessRE    = regexp.MustCompile(`(?i)\b(free|complimentary)\b.{0,50}\b(trial|access|internet|wi-?fi)\b|\b(trial|access)\b.{0,50}\b(free|complimentary)\b`)
	termsFieldRE    = regexp.MustCompile(`(?i)(terms|conditions|accept|agree)`)
	emailFieldRE    = regexp.MustCompile(`(?i)(^|[^a-z])e[-_]?mail([^a-z]|$)`)
	usernameFieldRE = regexp.MustCompile(`(^|[^a-z])(user(name)?|login|account|member|sign.?in)([^a-z]|$)`)
)

func parsePage(body, baseURL string) (portalPage, error) {
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return portalPage{}, err
	}
	page := portalPage{text: normalizedText(doc)}
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			switch strings.ToLower(node.Data) {
			case "form":
				page.forms = append(page.forms, readForm(node, baseURL))
			case "a":
				if href, ok := attribute(node, "href"); ok {
					if target := resolveURL(baseURL, href); target != "" {
						text := normalizedText(node)
						if label, ok := attribute(node, "aria-label"); ok {
							text += " " + label
						}
						page.links = append(page.links, portalLink{target: target, text: text})
					}
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	return page, nil
}

func readForm(node *html.Node, baseURL string) portalForm {
	form := portalForm{
		action: baseURL,
		method: strings.ToLower(http.MethodGet),
		text:   normalizedText(node),
	}
	if action, ok := attribute(node, "action"); ok && strings.TrimSpace(action) != "" {
		form.action = resolveURL(baseURL, action)
	}
	if method, ok := attribute(node, "method"); ok {
		form.method = strings.ToLower(strings.TrimSpace(method))
	}
	if enctype, ok := attribute(node, "enctype"); ok {
		form.enctype = strings.ToLower(strings.TrimSpace(enctype))
	}

	var walk func(*html.Node)
	walk = func(child *html.Node) {
		if child.Type == html.ElementNode {
			switch strings.ToLower(child.Data) {
			case "input":
				typ := "text"
				if value, ok := attribute(child, "type"); ok {
					typ = strings.ToLower(strings.TrimSpace(value))
				}
				if typ == "submit" || typ == "image" {
					if _, disabled := attribute(child, "disabled"); !disabled {
						form.submitCount++
					}
				}
				name, _ := attribute(child, "name")
				if name == "" {
					break
				}
				if _, disabled := attribute(child, "disabled"); disabled {
					break
				}
				value, _ := attribute(child, "value")
				_, checked := attribute(child, "checked")
				_, required := attribute(child, "required")
				form.fields = append(form.fields, formField{Name: name, Type: typ, Value: value, checked: checked, required: required})
			case "button":
				typ := "submit"
				if value, ok := attribute(child, "type"); ok {
					typ = strings.ToLower(strings.TrimSpace(value))
				}
				_, disabled := attribute(child, "disabled")
				if typ == "submit" && !disabled {
					form.submitCount++
				}
				name, _ := attribute(child, "name")
				if name != "" && !disabled {
					value, _ := attribute(child, "value")
					form.fields = append(form.fields, formField{Name: name, Type: typ, Value: value})
				}
			case "select", "textarea":
				name, _ := attribute(child, "name")
				if name != "" {
					form.fields = append(form.fields, formField{Name: name, Type: strings.ToLower(child.Data), Value: normalizedText(child)})
				}
			}
		}
		for grandchild := child.FirstChild; grandchild != nil; grandchild = grandchild.NextSibling {
			walk(grandchild)
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		walk(child)
	}
	return form
}

func attribute(node *html.Node, name string) (string, bool) {
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val, true
		}
	}
	return "", false
}

func normalizedText(node *html.Node) string {
	var text strings.Builder
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.TextNode {
			text.WriteByte(' ')
			text.WriteString(node.Data)
			return
		}
		if node.Type == html.ElementNode {
			switch strings.ToLower(node.Data) {
			case "script", "style", "noscript", "template":
				return
			}
			for _, name := range []string{"value", "aria-label", "title", "placeholder"} {
				if value, ok := attribute(node, name); ok {
					text.WriteByte(' ')
					text.WriteString(value)
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return strings.Join(strings.Fields(text.String()), " ")
}

// parseForm retains the small parser helper used by existing callers and tests.
func parseForm(body, baseURL string) (string, []formField) {
	page, err := parsePage(body, baseURL)
	if err != nil || len(page.forms) == 0 {
		return baseURL, nil
	}
	return page.forms[0].action, page.forms[0].fields
}

func unsupportedPortal(page portalPage, options Options) (string, string) {
	fields := page.text
	for _, form := range page.forms {
		for _, field := range form.fields {
			fields += " " + field.Name + " " + field.Type
		}
	}
	switch {
	case captchaRE.MatchString(fields):
		return "manual", "portal requires CAPTCHA; manual completion required"
	case otpRE.MatchString(fields):
		return "manual", "portal requires OTP or another verification code; manual completion required"
	case paymentRE.MatchString(fields):
		return "manual", "portal requires payment or billing details; manual completion required"
	case socialRE.MatchString(fields):
		return "social", "portal requires SSO or social login; manual completion required"
	case roomCodeRE.MatchString(fields):
		return "room_number", "portal requires a room number or access code; manual completion required"
	}
	if options.Username == "" {
		for _, form := range page.forms {
			for _, field := range form.fields {
				if isCredentialField(field) && !isEmailField(field) {
					return "manual", "portal requires credentials or other user-specific fields; manual completion required"
				}
			}
		}
	}
	return "", ""
}

func isEmailField(field formField) bool {
	if field.Type == "email" {
		return true
	}
	return field.Type == "text" && emailFieldRE.MatchString(strings.ToLower(field.Name))
}

// isUsernameField reports whether a text field names a login or account name
// (as opposed to a room number, access code, or another user-specific value).
func isUsernameField(field formField) bool {
	return field.Type == "text" && usernameFieldRE.MatchString(strings.ToLower(field.Name))
}

func isCredentialField(field formField) bool {
	switch field.Type {
	case "hidden", "submit", "button", "checkbox", "radio", "image", "reset":
		return false
	default:
		return true
	}
}

type portalCandidate struct {
	kind       string
	form       *portalForm
	link       *portalLink
	data       url.Values
	emailNames []string
	emailValue string
}

func portalCandidates(page portalPage, options Options) ([]portalCandidate, []string) {
	var candidates []portalCandidate
	var reasons []string
	for i := range page.forms {
		candidate, eligible, reason := prepareForm(&page.forms[i], options)
		if eligible {
			candidates = append(candidates, candidate)
		} else if reason != "" {
			reasons = append(reasons, reason)
		}
	}
	if freeAccessRE.MatchString(page.text) || acceptTermsRE.MatchString(page.text) {
		for i := range page.links {
			link := &page.links[i]
			if !freeAccessRE.MatchString(link.text) && !acceptTermsRE.MatchString(link.text) {
				continue
			}
			if !options.AutoAcceptTerms {
				reasons = append(reasons, "free-access link requires explicit terms consent")
				continue
			}
			candidates = append(candidates, portalCandidate{kind: "free_link", link: link})
		}
	}
	return candidates, reasons
}

func prepareForm(form *portalForm, options Options) (portalCandidate, bool, string) {
	if form.action == "" || (form.method != "get" && form.method != "post") {
		return portalCandidate{}, false, "portal form uses an unsupported action or method"
	}
	if form.method == "post" && form.enctype != "" && form.enctype != "application/x-www-form-urlencoded" {
		return portalCandidate{}, false, "portal form encoding requires manual completion"
	}
	if form.submitCount != 1 {
		return portalCandidate{}, false, "portal form does not have one unambiguous submit control"
	}

	candidate := portalCandidate{form: form, data: url.Values{}}
	hasTerms := acceptTermsRE.MatchString(form.text)
	for _, field := range form.fields {
		switch {
		case field.Type == "hidden":
			candidate.data.Add(field.Name, field.Value)
		case isEmailField(field):
			candidate.kind = "email"
			candidate.emailNames = append(candidate.emailNames, field.Name)
		case field.Type == "checkbox":
			isTerms := termsFieldRE.MatchString(field.Name) || (hasTerms && field.required)
			if isTerms {
				hasTerms = true
				if !options.AutoAcceptTerms {
					return portalCandidate{}, false, "terms acceptance requires explicit consent"
				}
				value := field.Value
				if value == "" {
					value = "on"
				}
				candidate.data.Add(field.Name, value)
			} else if field.checked {
				value := field.Value
				if value == "" {
					value = "on"
				}
				candidate.data.Add(field.Name, value)
			} else if field.required {
				return portalCandidate{}, false, "portal has an unknown required checkbox"
			}
		case field.Type == "radio":
			if !field.checked {
				return portalCandidate{}, false, "portal requires a manual choice"
			}
			candidate.data.Add(field.Name, field.Value)
		case field.Type == "submit" || field.Type == "image" || field.Type == "button":
			// The sole submit control is included below, like a browser click.
		case isCredentialField(field):
			if options.Username == "" {
				return portalCandidate{}, false, "portal requires credentials or other user-specific fields"
			}
			switch {
			case field.Type == "password":
				if options.Password == "" {
					return portalCandidate{}, false, "portal requires a password"
				}
				candidate.data.Add(field.Name, options.Password)
			case isUsernameField(field):
				candidate.data.Add(field.Name, options.Username)
			default:
				return portalCandidate{}, false, "portal requires credentials or other user-specific fields"
			}
			candidate.kind = "credentials"
		}
	}
	for _, field := range form.fields {
		if (field.Type == "submit" || field.Type == "image") && field.Name != "" {
			candidate.data.Add(field.Name, field.Value)
		}
	}

	if len(candidate.emailNames) > 0 {
		if options.Username != "" {
			// The stored login is the user's own address, so no fabricated
			// registration consent is needed.
			candidate.emailValue = options.Username
			candidate.kind = "credentials"
			return candidate, true, ""
		}
		if !options.AutoRegister {
			return portalCandidate{}, false, "email registration requires explicit registration consent"
		}
		if hasTerms && !options.AutoAcceptTerms {
			return portalCandidate{}, false, "terms acceptance requires explicit consent"
		}
		return candidate, true, ""
	}

	if !freeAccessRE.MatchString(form.text) && !acceptTermsRE.MatchString(form.text) {
		return portalCandidate{}, false, "portal form is not recognizably free access"
	}
	if !options.AutoAcceptTerms {
		return portalCandidate{}, false, "terms acceptance requires explicit consent"
	}
	candidate.kind = "click_through"
	return candidate, true, ""
}

func (candidate portalCandidate) execute(client *http.Client) (*portalResponse, error) {
	if candidate.link != nil {
		return request(client, http.MethodGet, candidate.link.target, nil)
	}
	if len(candidate.emailNames) > 0 {
		email := candidate.emailValue
		if email == "" {
			email = DisposableEmail()
		}
		for _, name := range candidate.emailNames {
			candidate.data.Set(name, email)
		}
	}
	return request(client, strings.ToUpper(candidate.form.method), candidate.form.action, candidate.data)
}
