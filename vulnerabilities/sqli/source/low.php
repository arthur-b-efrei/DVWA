<?php

// CORRECTION SQL INJECTION - Sécurisation maximale
// 1. Headers de sécurité
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");

if( isset( $_REQUEST[ 'Submit' ] ) ) {
	// Get input
	$id_input = $_REQUEST[ 'id' ];
	
	// 2. VALIDATION : Vérifier que l'ID est un entier positif
	// Vérifier que c'est numérique et convertir en entier
	if (!isset($id_input) || !is_numeric($id_input)) {
		$html .= '<pre>Erreur : L\'ID doit être un nombre valide.</pre>';
	} else {
		// 3. TYPE CASTING STRICT : Convertir en entier (supprime toute injection SQL)
		$id = intval($id_input);
		
		// Validation supplémentaire : l'ID doit être positif
		if ($id < 1) {
			$html .= '<pre>Erreur : L\'ID doit être un nombre positif.</pre>';
		} else {
			switch ($_DVWA['SQLI_DB']) {
				case MYSQL:
					// 4. REQUÊTES PRÉPARÉES : Protection contre SQL Injection
					// Utilisation de requêtes préparées avec placeholders
					$stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], 
						"SELECT first_name, last_name FROM users WHERE user_id = ?");
					
					if ($stmt) {
						// Binding du paramètre : 'i' = integer
						mysqli_stmt_bind_param($stmt, "i", $id);
						
						// Exécution de la requête
						if (mysqli_stmt_execute($stmt)) {
							// Récupération des résultats
							$result = mysqli_stmt_get_result($stmt);
							
							// Get results
							$found = false;
							while( $row = mysqli_fetch_assoc( $result ) ) {
								$found = true;
								// Get values
								$first = $row["first_name"];
								$last  = $row["last_name"];
								
								// 5. ÉCHAPPEMENT HTML : Protection contre XSS dans les résultats
								$first_escaped = htmlspecialchars($first, ENT_QUOTES | ENT_HTML5, 'UTF-8');
								$last_escaped = htmlspecialchars($last, ENT_QUOTES | ENT_HTML5, 'UTF-8');
								$id_escaped = htmlspecialchars($id, ENT_QUOTES | ENT_HTML5, 'UTF-8');
								
								// Feedback for end user avec valeurs échappées
								$html .= "<pre>ID: {$id_escaped}<br />First name: {$first_escaped}<br />Surname: {$last_escaped}</pre>";
							}
							
							if (!$found) {
								$html .= '<pre>Aucun utilisateur trouvé avec cet ID.</pre>';
							}
						} else {
							// Gestion d'erreur sécurisée (ne pas exposer les détails SQL)
							$html .= '<pre>Erreur : Impossible d\'exécuter la requête. Veuillez réessayer.</pre>';
						}
						
						mysqli_stmt_close($stmt);
					} else {
						// Gestion d'erreur si la préparation échoue
						$html .= '<pre>Erreur : Problème de connexion à la base de données.</pre>';
					}
					break;
					
				case SQLITE:
					global $sqlite_db_connection;
					
					// 6. REQUÊTES PRÉPARÉES POUR SQLITE : Protection contre SQL Injection
					try {
						$stmt = $sqlite_db_connection->prepare("SELECT first_name, last_name FROM users WHERE user_id = ?");
						
						if ($stmt) {
							// Binding du paramètre
							$stmt->bindValue(1, $id, SQLITE3_INTEGER);
							
							// Exécution
							$results = $stmt->execute();
							
							if ($results) {
								$found = false;
								while ($row = $results->fetchArray()) {
									$found = true;
									// Get values
									$first = $row["first_name"];
									$last  = $row["last_name"];
									
									// Échappement HTML
									$first_escaped = htmlspecialchars($first, ENT_QUOTES | ENT_HTML5, 'UTF-8');
									$last_escaped = htmlspecialchars($last, ENT_QUOTES | ENT_HTML5, 'UTF-8');
									$id_escaped = htmlspecialchars($id, ENT_QUOTES | ENT_HTML5, 'UTF-8');
									
									// Feedback for end user
									$html .= "<pre>ID: {$id_escaped}<br />First name: {$first_escaped}<br />Surname: {$last_escaped}</pre>";
								}
								
								if (!$found) {
									$html .= '<pre>Aucun utilisateur trouvé avec cet ID.</pre>';
								}
							} else {
								$html .= '<pre>Erreur : Impossible d\'exécuter la requête.</pre>';
							}
						} else {
							$html .= '<pre>Erreur : Problème de préparation de la requête.</pre>';
						}
					} catch (Exception $e) {
						// Gestion d'erreur sécurisée (ne pas exposer les détails techniques)
						$html .= '<pre>Erreur : Problème de connexion à la base de données.</pre>';
					}
					break;
			}
		}
	}
}

?>
