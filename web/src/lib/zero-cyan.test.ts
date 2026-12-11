import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

function files(dir: string): string[] {
	return readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
		entry.isDirectory() ? files(join(dir, entry.name)) : [join(dir, entry.name)]
	);
}

function hslHue(r: number, g: number, b: number): [number, number] {
	const max = Math.max(r, g, b);
	const min = Math.min(r, g, b);
	const delta = max - min;
	if (delta === 0) return [0, 0];
	const saturation = delta / (1 - Math.abs(max + min - 1));
	const hue =
		max === r ? ((g - b) / delta) % 6 : max === g ? (b - r) / delta + 2 : (r - g) / delta + 4;
	const degrees = (hue * 60) % 360;
	return [(degrees + 360) % 360, saturation];
}

function violations(source: string): string[] {
	const problems: string[] = [];
	const scales = ['cy' + 'an', 'te' + 'al', 'sk' + 'y'].join('|');
	if (new RegExp(`\\b(?:${scales})-\\d+\\b`, 'i').test(source)) problems.push('color utility');
	if (source.includes('{' + '@html')) problems.push('raw HTML');
	const keywords = [
		'aq' + 'ua',
		'cy' + 'an',
		'tur' + 'quoise',
		'aq' + 'uamarine',
		'te' + 'al',
		'deepsky' + 'blue',
		'darktur' + 'quoise',
		'lightcy' + 'an',
		'paletur' + 'quoise'
	].join('|');
	if (new RegExp(`\\b(?:${keywords})\\b`, 'i').test(source)) problems.push('color keyword');
	for (const match of source.matchAll(/#([\da-f]{3,8})\b/gi)) {
		let hex = match[1];
		if (hex.length === 3 || hex.length === 4) hex = [...hex.slice(0, 3)].map((c) => c + c).join('');
		if (hex.length !== 6 && hex.length !== 8) continue;
		const [h, s] = hslHue(
			...([0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255) as [number, number, number])
		);
		if (s >= 0.15 && h >= 165 && h <= 205) problems.push(`hex ${match[0]}`);
	}
	for (const match of source.matchAll(
		/\brgba?\(\s*([\d.]+)(%)?[, \s]+([\d.]+)(%)?[, \s]+([\d.]+)(%)?/gi
	)) {
		const rgb = [1, 3, 5].map((i) => Number(match[i]) / (match[i + 1] ? 100 : 255)) as [
			number,
			number,
			number
		];
		const [h, s] = hslHue(...rgb);
		if (s >= 0.15 && h >= 165 && h <= 205) problems.push(match[0]);
	}
	for (const match of source.matchAll(
		/\b(hsl|hsla|oklch)\(\s*([+-]?(?:\d+\.?\d*|\.\d+))(deg|rad|grad|turn)?%?[,\s]+([+-]?(?:\d+\.?\d*|\.\d+))%?[,\s]+([+-]?(?:\d+\.?\d*|\.\d+))(deg|rad|grad|turn)?/gi
	)) {
		const [, kind, rawFirst, firstUnit, second, rawThird, thirdUnit] = match;
		const hueDegrees = (value: string, unit?: string): number => {
			const angle = Number(value);
			switch (unit?.toLowerCase()) {
				case 'rad':
					return (angle * 180) / Math.PI;
				case 'grad':
					return angle * 0.9;
				case 'turn':
					return angle * 360;
				default:
					return angle;
			}
		};
		const first = ((hueDegrees(rawFirst, firstUnit) % 360) + 360) % 360;
		const third = ((hueDegrees(rawThird, thirdUnit) % 360) + 360) % 360;
		if (
			kind.toLowerCase().startsWith('hsl') &&
			Number(second) >= 15 &&
			first >= 165 &&
			first <= 205
		)
			problems.push(match[0]);
		if (kind.toLowerCase() === 'oklch' && Number(second) >= 0.05 && third >= 172 && third <= 238)
			problems.push(match[0]);
	}
	return problems;
}

void test('source contains no forbidden colors or raw HTML', () => {
	const errors = files('src').flatMap((file) =>
		violations(readFileSync(file, 'utf8')).map((error) => `${file}: ${error}`)
	);
	assert.deepEqual(errors, []);
});

void test('color guard detects unsafe examples', () => {
	assert.notDeepEqual(violations('#00' + 'ffff'), []);
	assert.notDeepEqual(violations('hsl(' + '180 100% 50%)'), []);
	for (const unit of ['deg', 'rad', 'grad', 'turn']) {
		const hue =
			unit === 'rad'
				? String((Math.PI * 180) / 180)
				: unit === 'grad'
					? '200'
					: unit === 'turn'
						? '0.5'
						: '180';
		assert.notDeepEqual(violations(`hsl(${hue}${unit} 100% 50%)`), []);
		assert.notDeepEqual(
			violations(
				`oklch(0.7 0.2 ${unit === 'rad' ? String((Math.PI * 190) / 180) : unit === 'grad' ? '211.111' : unit === 'turn' ? '0.5278' : '190'}${unit})`
			),
			[]
		);
	}
	assert.notDeepEqual(violations('oklch(70% 0.2 ' + '-170deg)'), []);
	assert.notDeepEqual(violations('oklch(70% 0.2 ' + '-0.5turn)'), []);
	assert.notDeepEqual(violations('rgb(' + '0 255 255)'), []);
	assert.notDeepEqual(violations('oklch(' + '0.7 0.2 190)'), []);
	assert.notDeepEqual(violations('bg-' + 'cy' + 'an-500'), []);
	assert.notDeepEqual(violations('background: linear-gradient(red, ' + 'te' + 'al)'), []);
	assert.notDeepEqual(violations('{' + '@html content}'), []);
});
