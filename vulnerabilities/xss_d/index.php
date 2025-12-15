<?php

define( 'DVWA_WEB_PAGE_TO_ROOT', '../../' );
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';

dvwaPageStartup( array( 'authenticated' ) );

$page = dvwaPageNewGrab();
$page[ 'title' ]   = 'Vulnerability: DOM Based Cross Site Scripting (XSS)' . $page[ 'title_separator' ].$page[ 'title' ];
$page[ 'page_id' ] = 'xss_d';
$page[ 'help_button' ]   = 'xss_d';
$page[ 'source_button' ] = 'xss_d';

dvwaDatabaseConnect();

$vulnerabilityFile = '';
switch( dvwaSecurityLevelGet() ) {
	case 'low':
		$vulnerabilityFile = 'low.php';
		break;
	case 'medium':
		$vulnerabilityFile = 'medium.php';
		break;
	case 'high':
		$vulnerabilityFile = 'high.php';
		break;
	default:
		$vulnerabilityFile = 'impossible.php';
		break;
}

require_once DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/xss_d/source/{$vulnerabilityFile}";

// CORRECTION XSS DOM - Sécurisation maximale
// 1. Header CSP strict (avec unsafe-inline nécessaire pour le script existant, mais sécurisé par whitelist)
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self';");
header("X-XSS-Protection: 1; mode=block");
header("X-Content-Type-Options: nosniff");

// 2. WHITELIST : Liste des langues autorisées (seules ces valeurs sont acceptées)
$allowed_languages = array('English', 'French', 'Spanish', 'German');
$selected_lang = '';

// 3. VALIDATION CÔTÉ SERVEUR : Vérifier que la langue demandée est dans la whitelist
if (isset($_GET['default']) && !empty($_GET['default'])) {
	$input_lang = trim($_GET['default']);
	// Vérifier si la langue est dans la liste autorisée
	if (in_array($input_lang, $allowed_languages, true)) {
		// 4. ÉCHAPPEMENT HTML : Échapper la valeur avant de l'utiliser dans le JavaScript
		$selected_lang = htmlspecialchars($input_lang, ENT_QUOTES | ENT_HTML5, 'UTF-8');
	} else {
		// Si la langue n'est pas valide, on ignore la valeur (sécurité par défaut)
		$selected_lang = '';
	}
}

# For the impossible level, don't decode the querystring
$decodeURI = "decodeURI";
if ($vulnerabilityFile == 'impossible.php') {
	$decodeURI = "";
}

// 5. GÉNÉRATION SÉCURISÉE DU JAVASCRIPT : Utiliser la valeur validée côté serveur
$page[ 'body' ] = <<<EOF
<div class="body_padded">
	<h1>Vulnerability: DOM Based Cross Site Scripting (XSS)</h1>

	<div class="vulnerable_code_area">
 
		<p>Please choose a language:</p>

		<form name="XSS" method="GET">
			<select name="default" id="langSelect">
EOF;

// 6. AFFICHAGE SÉCURISÉ : Utiliser createElement et textContent au lieu de document.write
if (!empty($selected_lang)) {
	// La valeur a été validée côté serveur et échappée
	$page[ 'body' ] .= "
				<option value='" . htmlspecialchars($selected_lang, ENT_QUOTES, 'UTF-8') . "'>" . htmlspecialchars($selected_lang, ENT_QUOTES, 'UTF-8') . "</option>
				<option value='' disabled='disabled'>----</option>";
}

$page[ 'body' ] .= <<<EOF
				<option value='English'>English</option>
				<option value='French'>French</option>
				<option value='Spanish'>Spanish</option>
				<option value='German'>German</option>
			</select>
			<input type="submit" value="Select" />
		</form>
	</div>
EOF;

$page[ 'body' ] .= "
	<h2>More Information</h2>
	<ul>
		<li>" . dvwaExternalLinkUrlGet( 'https://owasp.org/www-community/attacks/xss/' ) . "</li>
		<li>" . dvwaExternalLinkUrlGet( 'https://owasp.org/www-community/attacks/DOM_Based_XSS' ) . "</li>
		<li>" . dvwaExternalLinkUrlGet( 'https://www.acunetix.com/blog/articles/dom-xss-explained/' ) . "</li>
	</ul>
</div>\n";

dvwaHtmlEcho( $page );

?>
