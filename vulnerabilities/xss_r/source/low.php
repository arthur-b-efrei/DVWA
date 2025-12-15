<?php

// CORRECTION XSS RÉFLÉCHI - Sécurisation maximale
// 1. Header CSP strict pour empêcher l'exécution de scripts inline
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';");
// 2. Activation de la protection XSS du navigateur (au lieu de la désactiver)
header("X-XSS-Protection: 1; mode=block");
// 3. Header supplémentaire pour empêcher le MIME type sniffing
header("X-Content-Type-Options: nosniff");

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	// 4. Validation de l'entrée : vérifier qu'elle n'est pas vide et limiter la longueur
	$name = trim($_GET['name']);
	
	// Validation : longueur maximale raisonnable (évite les attaques par buffer overflow)
	if (strlen($name) > 100) {
		$html .= '<pre>Erreur : Le nom est trop long (maximum 100 caractères)</pre>';
	} else {
		// 5. ÉCHAPPEMENT HTML : Convertir tous les caractères spéciaux en entités HTML
		// ENT_QUOTES : échappe les guillemets simples et doubles
		// ENT_HTML5 : utilise les entités HTML5
		// UTF-8 : encodage UTF-8
		$name_escaped = htmlspecialchars($name, ENT_QUOTES | ENT_HTML5, 'UTF-8');
		
		// 6. Feedback pour l'utilisateur avec la valeur échappée (sécurisée)
		$html .= '<pre>Hello ' . $name_escaped . '</pre>';
	}
}

?>
