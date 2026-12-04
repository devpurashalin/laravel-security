<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_incident_occurrences', function (Blueprint $t) {
            $t->string('id', 64)->primary();
            $t->string('incident_id', 64)->index();
            $t->string('tenant')->nullable()->index();
            $t->string('correlation', 64)->nullable()->index();
            $t->unsignedSmallInteger('score');
            $t->string('action', 20);
            $t->text('payload');
            $t->timestamp('occurred_at')->index();
            $t->foreign('incident_id')->references('id')->on('security_incidents')->cascadeOnDelete();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_incident_occurrences');
    }
};
