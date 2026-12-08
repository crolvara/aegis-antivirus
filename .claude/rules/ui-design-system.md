# UI дизайн система

Целият интерфейс стои върху `aegis/gui/theme.py` (токени) и
`aegis/gui/widgets.py` (компоненти). Страниците са тънки - те подреждат
компоненти, не измислят стилове.

## Забранено в страниците

- **Hex цветове и magic spacing.** Само `COLORS[...]`, `SPACE[...]`, `RADIUS[...]`.
- **Per-instance `setStyleSheet`.** Единственото приемливо изключение е един
  динамичен цвят на отделен етикет (напр. стойност на StatCard). Всичко
  повтарящо се (редове в таблица!) минава през глобално QSS property -
  виж `QLabel[fileName="true"]`. Per-instance sheets се парсват за всеки widget.
- **Emoji като икони.** Само `icons.py`.
- **Гол `QMessageBox`.** Само `dialogs.ask()` / `dialogs.inform()`.
- **Синхронна мрежа или тежко I/O на GUI нишката.** → `QThread`.

## Тонове

Семантиката е `ok / warn / bad / info / neutral` и се подава като динамично
property `tone`. Стилът идва от `_tone_rules()` в theme.py и покрива badge,
chip, card tint, banner, toast, точка и текст. Никога не избирай цвят „на око":
зелено = защитен, кехлибар = внимание, червено = заплаха, синьо = информация.

След смяна на `tone` (или което и да е property) → `repolish(widget)`.

## Скелет на страница

```python
class XPage(ScrollPage):            # никога гол QWidget - дълга страница се отрязва
    def __init__(self, ctx):
        super().__init__()
        self.body.addWidget(PageHeader("Заглавие", "подзаглавие"))
        card = Card("Секция", "обяснение", icon_name="shield")
        card.body.addWidget(...)
        self.body.addWidget(card)
```

## Таблици

Винаги трите заедно, иначе таблицата изглежда счупена:

```python
style_table(table, row_height=56)
fit_columns(table, stretch_column=0, fixed={2: 150, 3: 132})  # fixed за колони с widget-и
frame, set_empty = table_card(table, EmptyState(...))
```

- Колона с cell widget **трябва** да е `fixed` - `ResizeToContents` мери само
  items и колоната се свива до заглавието.
- Cell widget само за показване → `passthrough(widget)` + празен `QTableWidgetItem`
  за tooltip и селекция.

## Празни състояния

Всяка таблица и всеки списък имат празно състояние, което казва **какво е
станало, какво значи и какво да направи потребителят**. Празен правоъгълник
не е приемлив.

## Достъпност и клавиатура

- Икон-бутон без tooltip не съществува: `icon_button(name, tooltip)` слага и
  `accessibleName`.
- Всеки интерактивен елемент има видим `:focus` стил.
- Формов ред = `SettingRow(title, description, control)` - контрола без
  обяснение какво прави е недовършена.
- Числово поле = `NumberInput` (native spin стрелките не са стилизируеми и са
  3px мишена).

## Обратна връзка

- Действие без резултат на екрана = бъг. Използвай `notify` сигнала на
  страницата (in-app toast) за краткото, `Banner` за състоянието на секцията.
- Windows tray balloon-ите се потискат от Focus Assist - те са **допълнение**
  към in-app toast, не заместител.
- Деструктивно действие: `dialogs.ask(..., destructive=True)` - фокусът остава
  на „Отказ", бутонът за потвърждение е червен.
