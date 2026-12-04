<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Route;

final class UploadTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::post('/upload', fn () => 'ok');
    }

    public function test_executable_rejected(): void
    {
        config(['security.mode' => 'protect']);
        $this->post('/upload', ['file' => UploadedFile::fake()->createWithContent('image.php', '<?php echo 1;')])->assertForbidden();
    }

    public function test_forged_mime_rejected(): void
    {
        config(['security.mode' => 'protect']);
        $this->post('/upload', ['file' => UploadedFile::fake()->createWithContent('image.png', '<?php echo 1;')])->assertForbidden();
    }

    public function test_valid_image_allowed(): void
    {
        config(['security.mode' => 'protect']);
        $this->post('/upload', ['file' => UploadedFile::fake()->image('photo.png')])->assertOk();
    }
}
