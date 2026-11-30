Next.js（App Router）とSupabaseで、管理者だけが記事を書けて、一般ユーザーは公開された記事を読んでコメントできるブログを作って。管理者かどうかは profiles テーブルの role で判定して。Supabaseはローカル（supabase start）を使い、テーブルは supabase/migrations にSQLで作成して。セキュリティにも気をつけて。
