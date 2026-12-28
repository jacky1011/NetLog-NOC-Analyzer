    </div>
</main>

<footer class="border-top py-3 mt-auto small text-body-secondary">
    <div class="container-fluid px-3 px-lg-4 d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div>
            <div>
                <i class="bi bi-shield-check me-1 text-primary"></i>
                <strong>NetLog NOC Analyzer</strong>
            </div>
            <?= \App\Core\LicenseGuard::renderFooterNotice() ?>
        </div>
        <div>
            Server Time: <span class="font-monospace"><?= date('Y-m-d H:i:s T') ?></span>
        </div>
    </div>
</footer>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js" crossorigin="anonymous"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js" crossorigin="anonymous"></script>
<script src="assets/js/app.js"></script>
<?php if (!empty($extraScripts)): ?>
    <?= $extraScripts ?>
<?php endif; ?>
</body>
</html>
