<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_runtime_modes', function (Blueprint $table) {
            $table->string('scope', 64)->primary();
            $table->unsignedBigInteger('revision')->default(0);
            $table->string('mode', 10)->nullable();
            $table->timestamps();
        });
        Schema::create('security_runtime_mode_history', function (Blueprint $table) {
            $table->string('scope', 64);
            $table->unsignedBigInteger('revision');
            $table->string('mode', 10)->nullable();
            $table->string('actor', 64);
            $table->timestamp('created_at');
            $table->primary(['scope', 'revision']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_runtime_mode_history');
        Schema::dropIfExists('security_runtime_modes');
    }
};
