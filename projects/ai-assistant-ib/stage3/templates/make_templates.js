// Создание нейтральных учебных шаблонов актов (docx). Оформление условное и не воспроизводит форму какой-либо организации.
// Шаблон можно заменить своим: метки {{...}} должны сохраниться (проверка — python3 test_acts.py).
const { Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, WidthType, AlignmentType: A, BorderStyle, Footer, Header, PageNumber } = require("docx");
const fs = require("fs"), path = require("path");
const F = "Arial", W = 9638, S = 21;
const line = { style: BorderStyle.SINGLE, size: 4, color: "808080" }, all = { top: line, bottom: line, left: line, right: line };
const p = (t, o = {}) => new Paragraph({ alignment: o.align || A.LEFT, keepNext: o.keepNext, pageBreakBefore: o.pageBreak, spacing: { before: o.before || 0, after: o.after ?? 80 },
  children: [new TextRun({ text: t, font: F, size: o.size || S, bold: o.bold, italics: o.italics })] });
const cell = (t, w, o = {}) => new TableCell({ width: { size: w, type: WidthType.DXA }, borders: all, margins: { top: 50, bottom: 50, left: 90, right: 90 }, children: [p(t, { after: 0, ...o })] });
const table = (cols, head, rows) => new Table({ width: { size: W, type: WidthType.DXA }, columnWidths: cols, rows: [
  ...(head ? [new TableRow({ tableHeader: true, children: head.map((t, i) => cell(t, cols[i], { bold: true })) })] : []),
  ...rows.map(r => new TableRow({ cantSplit: true, children: r.map((t, i) => cell(t, cols[i])) }))] });
const h = t => p(t, { bold: true, size: 24, before: 260, after: 100, keepNext: true });
const top = title => [p("{{?пометка}}{{пометка}}", { italics: true, size: 18, after: 200 }), p(title, { bold: true, size: 30, after: 60 }), p("{{система}} ({{сокращение}})", { size: 24, after: 200 }),
  table([3200, W - 3200], null, [["Организация", "{{организация}}"], ["Место составления", "{{город}}"], ["Дата", "____.____.{{год}}"], ["Утверждающее лицо", "{{утверждает_должность}}, {{утверждает_фио}}"], ["Подпись, дата", ""]]),
  h("1. Участники оценки"), p("Основание: приказ {{приказ}}."),
  ...[["председатель", "Председатель"], ["заместители", "Заместитель председателя"], ["члены", "Члены комиссии"]].flatMap(([k, t]) => [p("{{?" + k + "}}" + t, { bold: true, before: 100, keepNext: true }),
    table([900, 2900, W - 3800], null, [["№ {{" + k + ".номер}}", "{{" + k + ".фио}}", "{{" + k + ".должность}}"]])])];
const signs = () => [h("Подписи"), ...[["подпись_председателя", "Председатель"], ["подпись_заместителей", "Заместитель председателя"], ["подпись_членов", "Члены комиссии"]].flatMap(([k, t]) => [
  p("{{?" + k + "}}" + t, { bold: true, before: 100, keepNext: true }), table([4900, 2300, W - 7200], null, [["{{" + k + ".должность_с}}", "", "{{" + k + ".подпись}}"]])])];
const annex = t => [p("{{?справка}}Справка к акту: как получен результат", { bold: true, size: 24, pageBreak: true }), p("{{?справка}}Сформирована автоматически {{сформировано}}, правила расчета версии {{версия_правил}}.", { italics: true, size: 18 }),
  p("{{*расчет}}"), table([1900, W - 1900], ["{{?справка}}Пункт", t], [["{{следствия.пункт}}", "{{следствия.текст}}"]]),
  p("{{?есть_замечания}}Вопросы для проверки человеком", { bold: true, before: 200, keepNext: true }), p("{{*замечания}}")];
const doc = (title, children) => new Document({ creator: "ИИ-помощник, учебный стенд", title, sections: [{ properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } },
  headers: { default: new Header({ children: [new Paragraph({ alignment: A.RIGHT, children: [new TextRun({ font: F, size: 16, children: ["Учебный шаблон · ", PageNumber.CURRENT] })] })] }) }, children }] });
const a1 = [...top("Акт оценки уровня защищенности ПДн"), h("2. Результат по ПП РФ от 01.11.2012 № 1119"),
  table([5000, W - 5000], ["Показатель", "Значение"], [["Тип актуальных угроз", "{{тип_угроз}}-й тип"], ["Категории ПДн", "{{категории}}"], ["Субъекты", "{{субъекты}}"], ["Объем", "{{объем}}"], ["Уровень защищенности", "{{уровень}} (УЗ {{уровень}})"]]),
  ...signs(), ...annex("Требование, которое необходимо выполнить (ПП № 1119)")];
const a2 = [...top("Акт оценки класса защищенности ИС"), h("2. Оценка возможного ущерба"), p("Шкала учебного примера: {{шкала}}."),
  table([3638, 2000, 2000, 2000], ["Участник", "Конфиденциальность", "Целостность", "Доступность"], [["{{эксперты.подпись}}", "{{эксперты.к}}", "{{эксперты.ц}}", "{{эксперты.д}}"]]),
  p("", { after: 40 }), table([3638, 2000, 2000, 2000], null, [["Среднее", "{{среднее_к}}", "{{среднее_ц}}", "{{среднее_д}}"], ["Степень ущерба", "{{степень_к}}", "{{степень_ц}}", "{{степень_д}}"]]),
  h("3. Результат по приказу ФСТЭК России от 11.04.2025 № 117"),
  table([5000, W - 5000], ["Показатель", "Значение"], [["Тип системы", "{{тип_системы}}"], ["Масштаб", "{{масштаб}}"], ["Уровень значимости информации", "{{уз}}"], ["Класс защищенности", "{{класс}}"]]),
  ...signs(), ...annex("Что следует из присвоенного класса (приказ № 117)")];
(async () => { for (const [n, d] of [["akt_1119.docx", doc("Акт оценки уровня защищенности ПДн", a1)], ["akt_117.docx", doc("Акт оценки класса защищенности ИС", a2)]]) fs.writeFileSync(path.join(__dirname, n), await Packer.toBuffer(d)); })();
