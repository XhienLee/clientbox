<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';
cb_page(cb_setting('brand', 'Clientbox'), function () { ?>
    <h1>Client files</h1>
    <p class="lead">A private place to swap files with your clients. If you have a personal link, open that. Otherwise ask for one.</p>
    <p><a href="admin.php">Owner login</a></p>
<?php });
