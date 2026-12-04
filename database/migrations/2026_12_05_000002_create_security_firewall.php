<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_firewall_revisions', function (Blueprint $table) {
            $table->unsignedSmallInteger('id')->primary();
            $table->unsignedBigInteger('revision')->default(0);
        });
        Schema::create('security_firewall_rules', function (Blueprint $table) {
            $table->string('id', 64)->primary();
            $table->string('kind', 10);
            $table->string('type', 10);
            $table->boolean('cidr')->default(false);
            $table->unsignedBigInteger('expires')->default(0)->index();
            $table->text('encrypted');
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_firewall_rules');
        Schema::dropIfExists('security_firewall_revisions');
    }
};
