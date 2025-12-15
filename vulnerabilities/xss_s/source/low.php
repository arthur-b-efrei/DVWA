<?php

// CORRECTION XSS STOCKÉ - Sécurisation maximale
// 1. Header CSP strict pour empêcher l'exécution de scripts inline
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';");
// 2. Activation de la protection XSS du navigateur
header("X-XSS-Protection: 1; mode=block");
// 3. Header supplémentaire pour empêcher le MIME type sniffing
header("X-Content-Type-Options: nosniff");

if( isset( $_POST[ 'btnSign' ] ) ) {
	// Get input
	$message = trim( $_POST[ 'mtxMessage' ] );
	$name    = trim( $_POST[ 'txtName' ] );

	// 4. VALIDATION : Vérifier que les champs ne sont pas vides
	if (empty($message) || empty($name)) {
		$html .= '<pre>Erreur : Le nom et le message sont requis.</pre>';
	} else {
		// 5. VALIDATION : Vérifier la longueur (respect des maxlength du formulaire)
		if (strlen($name) > 10) {
			$html .= '<pre>Erreur : Le nom ne doit pas dépasser 10 caractères.</pre>';
		} elseif (strlen($message) > 50) {
			$html .= '<pre>Erreur : Le message ne doit pas dépasser 50 caractères.</pre>';
		} else {
			// 6. ÉCHAPPEMENT HTML : Protéger contre XSS avant stockage
			// On échappe les données AVANT de les stocker pour une double protection
			$message_escaped = htmlspecialchars($message, ENT_QUOTES | ENT_HTML5, 'UTF-8');
			$name_escaped = htmlspecialchars($name, ENT_QUOTES | ENT_HTML5, 'UTF-8');
			
			// 7. REQUÊTES PRÉPARÉES : Protection contre SQL Injection
			// Utilisation de requêtes préparées au lieu de concaténation directe
			$stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], 
				"INSERT INTO guestbook (comment, name) VALUES (?, ?)");
			
			if ($stmt) {
				// Binding des paramètres : 'ss' = deux strings
				mysqli_stmt_bind_param($stmt, "ss", $message_escaped, $name_escaped);
				
				// Exécution de la requête
				if (mysqli_stmt_execute($stmt)) {
					$html .= '<pre>Message ajouté avec succès.</pre>';
				} else {
					// Gestion d'erreur sécurisée (ne pas exposer les détails SQL)
					$html .= '<pre>Erreur : Impossible d\'ajouter le message. Veuillez réessayer.</pre>';
				}
				
				mysqli_stmt_close($stmt);
			} else {
				// Gestion d'erreur si la préparation échoue
				$html .= '<pre>Erreur : Problème de connexion à la base de données.</pre>';
			}
		}
	}
}

?>
