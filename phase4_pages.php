<?php
declare(strict_types=1);
/* Phase 4 routes + panels: heuristic field detection review, signer
   comments, phone-pad signature capture, help guides, signature ID
   cards, interim audit certificate. Included from index.php after the
   phase4_* modules; uses layout()/can_access() defined there. */

function p4_comments_thread_html(array $comments, string $emptyText): string {
    if (!$comments) return '<p class="muted">' . e($emptyText) . '</p>';
    $out = '<div class="sd-comments">';
    foreach ($comments as $c) {
        $who = ($c['author_kind'] ?? '') === 'sender' ? 'Sender' : 'Signer';
        $out .= '<article class="sd-comment"><p class="sd-comment-meta"><strong>'
            . e($c['author_name'] ?? $who) . '</strong> <span class="muted">(' . e($who)
            . ') &middot; ' . e($c['created_at'] ?? '') . ' UTC</span></p>'
            . '<p>' . nl2br(e($c['body'] ?? '')) . '</p></article>';
    }
    return $out . '</div>';
}

/** Signer-side ask-a-question sheet (own thread only). $token is signer token. */
function p4_signer_comments_panel(int $envId, int $signerId, string $token,
        string $title = '', string $senderName = '', string $error = ''): string {
    p4_collab_ensure_schema();
    $comments = p4_comments_for_signer($envId, $signerId);
    $who = $senderName !== '' ? $senderName : 'the sender';
    return '<section class="sd-action-panel" id="comments-panel" data-action-panel'
        . ($error !== '' ? ' data-server-error="1"' : '')
        . ' aria-labelledby="comments-panel-title">'
        . '<div class="sd-action-backdrop" data-close-panel></div>'
        . '<div class="sd-action-sheet" role="dialog" aria-modal="true" aria-labelledby="comments-panel-title">'
        . '<div class="sd-action-grab" aria-hidden="true"></div>'
        . '<div class="sd-action-head"><h2 id="comments-panel-title" tabindex="-1">Ask a question</h2>'
        . '<button type="button" class="btn-secondary sd-action-x" data-close-panel>Close</button></div>'
        . ($title !== '' ? '<p class="sd-action-doc">' . e($title) . '</p>' : '')
        . '<p>Your question goes to ' . e($who) . ' only. Other signers cannot see it. '
        . 'Their reply will appear here and by email. You can keep signing after you ask.</p>'
        . ($error !== '' ? '<div class="err" role="alert">' . e($error) . '</div>' : '')
        . p4_comments_thread_html($comments, 'No questions yet.')
        . '<form method="post" novalidate>' . csrf_field()
        . '<input type="hidden" name="action" value="comment">'
        . '<label>Your question<textarea name="comment_body" rows="4" maxlength="2000" required '
        . 'placeholder="For example: What start date should I put?"></textarea></label>'
        . '<p class="sd-field-error" data-error-for="comment_body" role="alert" hidden></p>'
        . '<div class="sd-action-actions"><button type="button" class="btn-secondary" data-close-panel>Cancel</button>'
        . '<button class="btn-secondary sd-sheet-primary">Send question</button></div></form></div></section>';
}

/** Sender-side comments section for envelope detail, with reply forms. */
function p4_sender_comments_section(int $envId, array $signers): string {
    p4_collab_ensure_schema();
    $comments = p4_comments_for_sender($envId);
    $unread = p4_comments_unread_count_sender($envId);
    $out = '<h2>Signer questions' . ($unread ? ' <span class="badge">' . $unread . ' new</span>' : '') . '</h2>'
        . '<p class="muted">Each signer has a private thread with you; signers cannot see each other\'s questions.</p>'
        . p4_comments_thread_html($comments, 'No signer questions yet.');
    foreach ($signers as $s) {
        $out .= '<form method="post" action="index.php?page=envelope_comment_reply&amp;id=' . $envId . '">'
            . csrf_field() . '<input type="hidden" name="signer_id" value="' . (int)$s['id'] . '">'
            . '<label>Reply to ' . e($s['name']) . '<textarea name="comment_body" rows="2" maxlength="2000" required></textarea></label>'
            . '<div class="sd-actions"><button class="btn-secondary">Send reply</button></div></form>';
    }
    return $out;
}

/** Signature ID cards section (evidence differentiator). */
function p4_signature_cards_section(int $envId): string {
    $cards = p4_signature_id_cards($envId);
    if (!$cards) return '';
    $out = '<h2>Signature ID cards</h2><p class="muted">Each applied signature linked to its audit events.</p><div class="sd-cards">';
    foreach ($cards as $c) {
        $out .= '<article class="sd-card"><h3>' . e($c['name'] ?? '') . '</h3>'
            . '<p>' . e($c['email'] ?? '') . '<br>Signed ' . e($c['signed_at'] ?? '')
            . ' UTC &middot; ' . e($c['sig_type'] ?? '') . ' signature'
            . (!empty($c['consent_version']) ? '<br>Consent disclosure version ' . e($c['consent_version']) : '')
            . '</p>';
        if (!empty($c['events'])) {
            $out .= '<ul class="sd-card-events">';
            foreach ($c['events'] as $ev) {
                $out .= '<li>' . e($ev['created_at'] ?? '') . ' UTC &middot; ' . e($ev['event'] ?? '')
                    . (!empty($ev['detail']) ? ' &middot; ' . e($ev['detail']) : '') . '</li>';
            }
            $out .= '</ul>';
        }
        $out .= '</article>';
    }
    return $out . '</div>';
}

/** Phone-pad panel inside the signature section (desktop signer). */
function p4_phone_pad_panel(string $token): string {
    return '<div class="sd-phone-pad" id="phone-pad-panel">'
        . '<p>Prefer to draw on your phone? Show a QR code and draw there instead. '
        . 'The link works for 15 minutes and only for this signature.</p>'
        /* No nested <form>: this panel sits inside the sign form, and a
           nested form's </form> closes the sign form in browsers,
           orphaning consent + the Sign submit button (15 Dec QA). */
        . '<div id="phone-pad-form" data-csrf="' . e(csrf_token()) . '">'
        . '<input type="hidden" data-phone-action value="phone_pad_start">'
        . '<div class="sd-actions"><button type="button" class="btn-secondary" id="phone-pad-btn">'
        . icon('phone') . 'Draw on my phone</button></div></div>'
        . '<div id="phone-pad-result" aria-live="polite"></div></div>';
}

function p4_public_routes(string $page): bool {
    if ($page === 'help') {
        $slug = input_string($_GET['topic'] ?? '');
        if ($slug !== '') {
            $t = p4_help_topic($slug);
            if (!$t) { layout('Help', '<h1>Guide not found</h1><p><a href="index.php?page=help">All guides</a></p>'); return true; }
            $body = '<p><a href="index.php?page=help">All guides</a></p><h1>' . e($t['title']) . '</h1>'
                . '<p class="muted">' . e($t['role']) . ' &middot; about ' . (int)$t['minutes'] . ' minute'
                . ((int)$t['minutes'] === 1 ? '' : 's') . '</p><ol class="sd-help-steps">';
            foreach ($t['steps'] as $step) $body .= '<li>' . e($step) . '</li>';
            $body .= '</ol>';
            if (!empty($t['tip'])) $body .= '<div class="flash">Tip: ' . e($t['tip']) . '</div>';
            layout($t['title'], $body);
            return true;
        }
        $body = '<h1>Help guides</h1><p class="sd-lede">Short guides by role. Each takes a minute or two.</p>';
        $byRole = [];
        foreach (p4_help_topics() as $t) $byRole[$t['group'] ?? $t['role']][] = $t;
        foreach ($byRole as $role => $topics) {
            $body .= '<h2>' . e($role) . '</h2><div class="sd-cards">';
            foreach ($topics as $t) {
                $body .= '<article class="sd-card"><h3><a href="index.php?page=help&amp;topic=' . e($t['slug']) . '">'
                    . e($t['title']) . '</a></h3><p class="muted">About ' . (int)$t['minutes']
                    . ' minute' . ((int)$t['minutes'] === 1 ? '' : 's') . '</p></article>';
            }
            $body .= '</div>';
        }
        $body .= '<h2>Developers</h2><div class="sd-cards"><article class="sd-card">'
            . '<h3><a href="api.php?action=openapi">API description (OpenAPI)</a></h3>'
            . '<p class="muted">Machine-readable list of every API action. '
            . 'See the Use the API guide above for the plain-language version.</p></article></div>';
        layout('Help guides', $body);
        return true;
    }
    if ($page === 'phone_pad') {
        p4_collab_ensure_schema();
        $token = input_string($_GET['token'] ?? ($_POST['token'] ?? ''));
        if (!p4_rate_ok('phone_pad:' . ip(), 30, 600)) {
            layout('Signature pad', '<h1>Too many attempts</h1><p>Please wait a few minutes and try again.</p>');
            return true;
        }
        $sess = $token !== '' ? p4_phone_pad_lookup($token) : null;
        if (!$sess) {
            layout('Signature pad', '<div class="sd-auth"><h1>This signature link is not available</h1>'
                . '<p class="sd-lede">It may have expired (links last 15 minutes) or already been used. '
                . 'Go back to the signing page and choose Draw on my phone again.</p></div>');
            return true;
        }
        $err = '';
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            $png = input_string($_POST['sig_png'] ?? '');
            $raw = null;
            if (strpos($png, 'data:image/') === 0) {
                $comma = strpos($png, ',');
                $raw = $comma === false ? null : base64_decode(substr($png, $comma + 1), true);
                if ($raw === false) $raw = null;
            }
            if ($raw === null) $err = 'Draw your signature first, then tap Use this signature.';
            else {
                [$norm, $imgErr] = p3_sig_image_normalise_v2($raw, ['source' => 'auto']);
                if ($norm === null) $err = $imgErr ?: 'That signature could not be read. Clear it and draw again.';
                else {
                    $res = p4_phone_pad_complete($token, $norm);
                    if (!empty($res['ok'])) {
                        layout('Signature sent', '<div class="sd-auth"><h1>Signature sent</h1>'
                            . '<p class="sd-lede">Your signature is on its way back to the signing page. '
                            . 'You can close this tab and finish signing there.</p></div>');
                        return true;
                    }
                    $err = (string)($res['error'] ?? 'Could not save that signature. Try again.');
                }
            }
        }
        layout('Draw your signature',
            '<h1>Draw your signature</h1><p>Hello ' . e($sess['signer_name'] ?? '')
            . ', draw below for <strong>' . e($sess['envelope_title'] ?? 'your document') . '</strong>. '
            . 'Landscape gives you more room.</p>'
            . ($err ? '<div class="err" role="alert">' . e($err) . '</div>' : '')
            . '<form method="post" id="phone-pad-sign-form">' . csrf_field()
            . '<input type="hidden" name="token" value="' . e($token) . '">'
            . '<input type="hidden" name="sig_png" id="phone-pad-png" value="">'
            . '<div class="sd-sig-pad-wrap"><canvas id="phone-pad-canvas" class="sd-sig-canvas" '
            . 'aria-label="Signature drawing pad"></canvas></div>'
            . '<div class="sd-actions"><button type="button" class="btn-secondary" id="phone-pad-clear">Clear</button>'
            . '<button type="button" class="btn-secondary" id="phone-pad-undo">Undo stroke</button>'
            . '<span class="sd-spacer"></span><button id="phone-pad-submit">Use this signature</button></div></form>'
            . '<script src="'.asset_url('assets/sigpad.js').'" defer></script>'
            . '<script src="'.asset_url('assets/phase4.js').'" defer></script>');
        return true;
    }
    if ($page === 'phone_pad_poll') {
        header('Content-Type: application/json'); header('Cache-Control: no-store, private');
        p4_collab_ensure_schema();
        $token = input_string($_GET['token'] ?? '');
        // Poll is authorised by the signer token, same as the sign page.
        $signer = null;
        if ($token !== '') {
            $st = db()->prepare('SELECT id, envelope_id FROM signers WHERE token_hash=?');
            $st->execute([hash('sha256', $token)]);
            $signer = $st->fetch() ?: null;
        }
        if (!$signer) { http_response_code(404); echo json_encode(['status' => 'not_found']); return true; }
        $poll = p4_phone_pad_poll((int)$signer['envelope_id'], (int)$signer['id'], 'signature');
        echo json_encode(['status' => $poll['status'] ?? 'none']);
        return true;
    }
    return false;
}

function p4_private_routes(string $page): bool {
    if ($page === 'detect_fields') {
        $id = (int)($_GET['id'] ?? ($_POST['id'] ?? 0));
        $env = get_envelope($id);
        if (!$env || !can_access($env)) { layout('Not found', '<h1>Envelope not found</h1>'); return true; }
        if ($env['status'] !== 'draft') {
            layout('Detect fields', '<h1>Detection needs a draft</h1><p>Fields can only change while the envelope is a draft.</p>'
                . '<p><a href="index.php?page=envelope&amp;id=' . $id . '">Back to envelope</a></p>');
            return true;
        }
        $signers = get_signers($id);
        $docs = v5doc_list_documents(db(), $id)
            ?: [['doc_index' => 0, 'original_name' => $env['original_name'], 'stored_name' => $env['stored_name']]];
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'apply_detected') {
            csrf_check();
            $raw = json_decode(input_string($_POST['proposals_json'] ?? ''), true);
            // Scalar POST only (front door rejects array values): keep_<i>, signer_for_<i>.
            $keep = []; $signerFor = [];
            foreach (array_keys(is_array($raw) ? $raw : []) as $i) {
                if (!empty($_POST['keep_' . $i])) $keep[] = (int)$i;
                $signerFor[$i] = (int)($_POST['signer_for_' . $i] ?? 1);
            }
            if (!is_array($raw) || !$keep) {
                flash('Nothing selected. Tick at least one suggested field to add it.');
                header('Location: index.php?page=detect_fields&id=' . $id); exit;
            }
            $added = 0;
            foreach ($keep as $i) {
                $pr = $raw[$i] ?? null;
                if (!is_array($pr) || !in_array($pr['type'] ?? '', FIELD_TYPES, true)) continue;
                $si = max(1, min(count($signers), (int)($signerFor[$i] ?? 1)));
                [$fw, $fh] = field_size($pr);
                db()->prepare('INSERT INTO fields (envelope_id,signer_id,type,label,page,x,y,required,options,doc_index,w,h,default_value,formula,conditional,font_size) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                    ->execute([$id, $signers[$si - 1]['id'], $pr['type'],
                        trunc(trim((string)($pr['label'] ?? $pr['type'])), 255),
                        max(1, min(500, (int)($pr['page'] ?? 1))),
                        max(0, min(98, (float)($pr['x'] ?? 10))), max(0, min(98, (float)($pr['y'] ?? 80))),
                        1, null, max(0, min(9, (int)($pr['doc_index'] ?? 0))), $fw, $fh, null, null, null, field_font_size($pr['font_size'] ?? null)]);
                $added++;
            }
            audit($id, 'fields_detected', $added . ' suggested field(s) confirmed by sender');
            flash($added . ' suggested field(s) added. Review them in Prepare before sending.');
            header('Location: index.php?page=prepare&id=' . $id); exit;
        }
        $all = []; $notes = [];
        foreach ($docs as $d) {
            $path = storage_file($d['stored_name']);
            if (!$path) { $notes[] = $d['original_name'] . ': file missing, skipped.'; continue; }
            $res = p4_detect_fields_in_pdf($path, (int)$d['doc_index']);
            foreach (($res['proposals'] ?? []) as $pr) $all[] = $pr;
            foreach (($res['notes'] ?? []) as $n) $notes[] = $d['original_name'] . ': ' . $n;
        }
        $body = '<h1>Suggested fields: ' . e($env['title']) . '</h1>'
            . '<p>The scanner read the document text for labels like Signature and Date, ruled lines, '
            . 'and placeholders. <strong>Nothing is added until you confirm.</strong> Check each suggestion '
            . 'against the document in Prepare after adding.</p>';
        foreach ($notes as $n) $body .= '<p class="muted">' . e($n) . '</p>';
        if (!$all) {
            $body .= '<div class="sd-empty"><p>No field suggestions found. Scanned or image-only PDFs have no '
                . 'readable text, so detection cannot help there. Place fields manually in Prepare.</p></div>'
                . '<p><a href="index.php?page=prepare&amp;id=' . $id . '">Open Prepare</a></p>';
            layout('Suggested fields', $body);
            return true;
        }
        $body .= '<form method="post">' . csrf_field()
            . '<input type="hidden" name="action" value="apply_detected">'
            . '<input type="hidden" name="proposals_json" value="' . e(json_encode($all)) . '">'
            . '<div class="sd-table-wrap"><table><tr><th scope="col">Add</th><th scope="col">Field</th>'
            . '<th scope="col">Where</th><th scope="col">Confidence</th><th scope="col">Why</th><th scope="col">Signer</th></tr>';
        foreach ($all as $i => $pr) {
            $conf = (int)round(((float)($pr['confidence'] ?? 0)) * 100);
            $body .= '<tr><td><input type="checkbox" name="keep_' . $i . '" value="' . $i . '"'
                . ($conf >= 60 ? ' checked' : '') . ' aria-label="Add ' . e($pr['label'] ?? '') . '"></td>'
                . '<td><strong>' . e($pr['label'] ?? '') . '</strong><br><span class="muted">' . e($pr['type'] ?? '') . '</span></td>'
                . '<td>Document ' . ((int)($pr['doc_index'] ?? 0) + 1) . ', page ' . (int)($pr['page'] ?? 1)
                . '<br><span class="muted">' . e(round((float)($pr['x'] ?? 0))) . '%, ' . e(round((float)($pr['y'] ?? 0))) . '%</span></td>'
                . '<td>' . $conf . '%</td><td>' . e($pr['reason'] ?? '') . '</td><td>'
                . '<select name="signer_for_' . $i . '" aria-label="Signer for ' . e($pr['label'] ?? '') . '">';
            foreach ($signers as $si => $s) {
                $body .= '<option value="' . ($si + 1) . '">' . e($s['name']) . '</option>';
            }
            $body .= '</select></td></tr>';
        }
        $body .= '</table></div><div class="sd-actions"><button>Add selected fields</button>'
            . '<a class="btn btn-secondary" href="index.php?page=prepare&amp;id=' . $id . '">Cancel</a></div></form>';
        layout('Suggested fields', $body);
        return true;
    }
    if ($page === 'envelope_comment_reply') {
        $id = (int)($_GET['id'] ?? 0);
        $env = get_envelope($id);
        if (!$env || !can_access($env)) { layout('Not found', '<h1>Envelope not found</h1>'); return true; }
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            p4_collab_ensure_schema();
            $sid = (int)($_POST['signer_id'] ?? 0);
            $signer = null;
            foreach (get_signers($id) as $s) if ((int)$s['id'] === $sid) $signer = $s;
            if (!$signer) { flash('Signer not found.'); header('Location: index.php?page=envelope&id=' . $id); exit; }
            $res = p4_comment_add($id, $sid, 'sender', current_user()['name'] ?: 'Sender',
                input_string($_POST['comment_body'] ?? ''));
            if (!empty($res['ok'])) {
                p4_comments_mark_read_sender($id);
                send_mail($signer['email'], 'Reply about: ' . $env['title'],
                    "The sender replied to your question about \"" . $env['title'] . "\".\n\n"
                    . input_string($_POST['comment_body'] ?? '')
                    . "\n\nOpen your signing link to continue. If you no longer have it, ask the sender to resend.");
                flash('Reply sent to ' . $signer['name'] . '.');
            } else {
                flash((string)($res['error'] ?? 'Could not send that reply.'));
            }
        }
        header('Location: index.php?page=envelope&id=' . $id); exit;
    }
    if ($page === 'interim_certificate') {
        $id = (int)($_GET['id'] ?? 0);
        $env = get_envelope($id);
        if (!$env || !can_access($env)) { layout('Not found', '<h1>Envelope not found</h1>'); return true; }
        $lines = p4_interim_certificate_lines($id);
        if (($_GET['format'] ?? '') === 'text') {
            header('Content-Type: text/plain; charset=utf-8');
            header('Content-Disposition: attachment; filename="interim-certificate-' . $id . '.txt"');
            echo implode("\n", $lines) . "\n";
            return true;
        }
        $body = '<h1>Interim audit certificate</h1>'
            . '<p class="muted">For in-flight envelopes. This is not the final certificate; '
            . 'the final certificate is issued when signing completes.</p><div class="sd-card"><pre class="sd-cert-pre">'
            . e(implode("\n", $lines)) . '</pre></div>'
            . '<div class="sd-actions"><a class="btn" href="index.php?page=interim_certificate&amp;id=' . $id
            . '&amp;format=text">Download as text</a>'
            . '<a class="btn btn-secondary" href="index.php?page=envelope&amp;id=' . $id . '">Back to envelope</a></div>';
        layout('Interim audit certificate', $body);
        return true;
    }
    return false;
}
