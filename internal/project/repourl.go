package project

import (
	"net/url"
	"strings"
)

// NormalizeRepositoryURL ramène l'URL d'un dépôt à « hôte/chemin », pour comparer l'URL
// de clonage d'un développeur à celle d'un projet : schéma, identifiants, port par défaut,
// suffixe « .git », barres finales et casse ne comptent pas. Formes acceptées : http(s)://,
// ssh://, git:// et la forme courte de git (git@hôte:groupe/dépôt). ok est faux si s n'est
// pas l'URL d'un dépôt.
//
// La casse est ignorée parce que les forges prises en charge (GitHub, GitLab) l'ignorent.
func NormalizeRepositoryURL(s string) (normalized string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxForgeURL || !validText(s, maxForgeURL) {
		return "", false
	}
	var host, path string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", false
		}
		ports := map[string]string{"https": "443", "http": "80", "ssh": "22", "git": "9418"}
		def, known := ports[strings.ToLower(u.Scheme)]
		if !known {
			return "", false
		}
		host, path = u.Hostname(), u.Path
		if p := u.Port(); p != "" && p != def {
			host += ":" + p
		}
	} else {
		// Forme courte : [compte@]hôte:chemin, sans « / » avant le deux-points.
		var found bool
		if host, path, found = strings.Cut(s, ":"); !found || strings.Contains(host, "/") {
			return "", false
		}
		host = host[strings.LastIndex(host, "@")+1:]
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	path = strings.Trim(path, "/")
	if host == "" || path == "" {
		return "", false
	}
	return strings.ToLower(host + "/" + path), true
}
